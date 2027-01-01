#!/usr/bin/env python3

import asyncio
import heapq
import json
import re
import sys
import time
from datetime import UTC, datetime
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path as FilePath
from typing import Any

import aiofiles
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Path,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field, StrictBool

from api.core.config import _get_system_value
from api.i18n import _
from api.infrastructure.errors.responses import media_response

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import (
    require_key_export_proof,
    verify_csrf_token_state_changing,
)
from ...certificates.device_service import DeviceServiceCertRequest
from ...certificates.internal_ca import InternalCAManager, get_internal_ca_manager
from ...certificates.local_issuer import (
    LocalCertConflictError,
    LocalCertIPOutOfRangeError,
    LocalCertIssuerError,
    LocalCertNotFoundError,
    LocalCertValidationError,
    get_local_cert_issuer,
)
from ...certificates.owned_operation import drain_owned
from ...certificates.tls_peer import request_client_certificate_mode
from ...core.database import db
from ...core.exceptions import (
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...infrastructure.persistence.atomic_config import write_override_atomic
from ...network.dns_filter.local_records import get_local_dns_manager
from ...network.dns_filter.local_records_models import (
    LocalDnsRecord,
    local_record_certificate_serial,
)
from ..models.responses import (
    BackupCAResponse,
    CAStatusResponse,
    CertificateDetailsResponse,
    DeviceServiceCertListItem,
    DeviceServiceCertListResponse,
    ExpirationStatusResponse,
    ImportLocalCertResponse,
    IssueCustomCertRequest,
    IssueCustomCertResponse,
    IssueDeviceServiceCertResponse,
    IssueLocalCertRequest,
    IssueLocalCertResponse,
    ListCABackupsResponse,
    ListCertificatesResponse,
    LocalCertListItem,
    LocalCertListResponse,
    LocalDnsAddressChange,
    MTLSStatusResponse,
    RegenerateCRLResponse,
    RenewLocalCertRequest,
    RenewLocalCertResponse,
    RestoreCAResponse,
    RevokeCertificateResponse,
    SignCSRResponse,
    ToggleMTLSResponse,
)
from ._common import crud_endpoint, standard_response

ROOT_CA_WARNING_DAYS = _get_system_value("ROOT_CA_WARNING_DAYS", 90, int)
INTERMEDIATE_CA_WARNING_DAYS = _get_system_value(
    "INTERMEDIATE_CA_WARNING_DAYS", 60, int
)
REVOKE_RATE_LIMIT_SECONDS = _get_system_value("REVOKE_RATE_LIMIT_SECONDS", 5, int)

BACKUP_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]+$")


async def _read_ca_cert_status(cert_path, warning_days: int) -> dict[str, Any]:
    if not cert_path.exists():
        return {"exists": False}

    try:
        async with aiofiles.open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(await f.read())

        now = datetime.now(UTC)
        expiry = cert.not_valid_after_utc
        days_remaining = (expiry - now).days

        return {
            "exists": True,
            "subject": cert.subject.rfc4514_string(),
            "serial_number": str(cert.serial_number),
            "not_valid_before": cert.not_valid_before_utc.isoformat(),
            "not_valid_after": expiry.isoformat(),
            "days_remaining": days_remaining,
            "status": (
                "expired"
                if days_remaining < 0
                else ("warning" if days_remaining < warning_days else "healthy")
            ),
            "key_size": cert.public_key().key_size,
            "signature_algorithm": cert.signature_algorithm_oid._name,
        }
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to read CA certificate at {cert_path}: {e}", exc_info=True
        )
        return {"exists": True, "error": _("Failed to read certificate details")}


def _parse_iso_datetime(iso_str: str) -> datetime:
    return datetime.fromisoformat(iso_str.replace("Z", "+00:00"))


certificates_router = APIRouter(
    prefix="/certificates",
    tags=["Certificate Management"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class RevokeCertificateRequest(BaseModel):
    serial_number: int = Field(
        ..., description="Serial number of certificate to revoke"
    )
    reason: str = Field(
        "unspecified",
        description="Revocation reason",
        pattern="^(unspecified|key_compromise|ca_compromise|affiliation_changed|superseded|cessation_of_operation)$",
    )
    confirm_ca_compromise: bool = Field(
        False,
        description="Must be True when reason is 'ca_compromise' to confirm this catastrophic action",
    )


class BackupCARequest(BaseModel):
    include_root: bool = Field(True, description="Include Root CA in backup")
    include_intermediate: bool = Field(
        True, description="Include Intermediate CA in backup"
    )


@certificates_router.get(
    "/ca/status",
    response_model=CAStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get comprehensive CA infrastructure status",
)
@crud_endpoint("CA status", "get", audit_log=False)
async def get_ca_status(current_user: User = Depends(require_roles(["admin"]))):
    ca_manager = get_internal_ca_manager()
    result = {
        "root_ca": None,
        "intermediate_ca": None,
        "certificates_issued": 0,
        "infrastructure_ready": False,
    }

    result["root_ca"] = await _read_ca_cert_status(
        ca_manager.root_ca_cert, ROOT_CA_WARNING_DAYS
    )
    result["intermediate_ca"] = await _read_ca_cert_status(
        ca_manager.intermediate_ca_cert, INTERMEDIATE_CA_WARNING_DAYS
    )

    try:
        cert_list = await ca_manager.list_certificates()
        result["certificates_issued"] = cert_list.get("count", 0)
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Failed to get certificate count: {e}", exc_info=True
        )

    result["infrastructure_ready"] = (
        result["root_ca"] is not None
        and result["root_ca"].get("exists", False)
        and result["intermediate_ca"] is not None
        and result["intermediate_ca"].get("exists", False)
    )

    return result


@certificates_router.get(
    "/list",
    response_model=ListCertificatesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all issued certificates with optional filtering",
)
@crud_endpoint("certificates", "list", audit_log=False)
async def list_certificates(
    status_filter: str | None = Query(
        None, description="Filter by status: active, revoked, expired"
    ),
    cert_type: str | None = Query(
        None, description="Filter by type: server, client, admin"
    ),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(require_roles(["admin"])),
):
    ca_manager = get_internal_ca_manager()
    cert_data = await ca_manager.list_certificates()

    certificates = cert_data.get("certificates", {})

    filtered = {}
    now = datetime.now(UTC)
    for serial, info in certificates.items():
        expiry_str = info.get("expiry_date")
        if expiry_str:
            try:
                expiry = _parse_iso_datetime(expiry_str)
                if expiry < now and info.get("status") == "active":
                    info["status"] = "expired"
            except (ValueError, TypeError) as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        if status_filter and info.get("status") != status_filter:
            continue
        if cert_type and info.get("certificate_type") != cert_type:
            continue
        filtered[serial] = info

    page_end = offset + limit
    top_serials = heapq.nlargest(page_end, filtered.keys(), key=int)
    paginated = top_serials[offset:page_end]

    result_certs = []
    try:
        pending_rows = (
            await db.mget([f"cert_revocation_pending:{serial}" for serial in paginated])
            if paginated
            else []
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Could not read certificate cleanup status: %s", exc
        )
        pending_rows = [None] * len(paginated)
        cleanup_status_known = False
    else:
        cleanup_status_known = True
    for serial, pending in zip(paginated, pending_rows, strict=False):
        cert_info = filtered[serial].copy()
        cert_info["serial_number"] = serial
        cert_info["network_cleanup_pending"] = (
            isinstance(pending, dict) if cleanup_status_known else None
        )
        if isinstance(pending, dict):
            cert_info["network_cleanup_attempts"] = pending.get("attempts", 0)
        result_certs.append(cert_info)

    return {
        "certificates": result_certs,
        "total": len(filtered),
        "limit": limit,
        "offset": offset,
        "database_created": cert_data.get("database_created"),
        "last_updated": cert_data.get("last_updated"),
    }


@certificates_router.get(
    "/details/{serial_number}",
    response_model=CertificateDetailsResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "Certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Get detailed information about a specific certificate",
)
@crud_endpoint("certificate details", "get", audit_log=False)
async def get_certificate_details(
    serial_number: int = Path(..., ge=1),
    current_user: User = Depends(require_roles(["admin"])),
):
    ca_manager = get_internal_ca_manager()
    cert_data = await ca_manager.list_certificates()

    serial_str = str(serial_number)
    certificates = cert_data.get("certificates", {})

    if serial_str not in certificates:
        raise HTTPNotFoundError(detail=_("Certificate not found"))

    cert_info = certificates[serial_str].copy()
    cert_info["serial_number"] = serial_str
    pending = await db.get(f"cert_revocation_pending:{serial_str}")
    cert_info["network_cleanup_pending"] = isinstance(pending, dict)
    if isinstance(pending, dict):
        cert_info["network_cleanup_attempts"] = pending.get("attempts", 0)

    now = datetime.now(UTC)
    expiry_str = cert_info.get("expiry_date")
    if expiry_str:
        try:
            expiry = _parse_iso_datetime(expiry_str)
            cert_info["days_remaining"] = (expiry - now).days
            if expiry < now and cert_info.get("status") == "active":
                cert_info["status"] = "expired"
        except (ValueError, TypeError) as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

    return cert_info


def _require_ca_compromise_confirmation(
    reason: str, confirmed: bool, *, username: str, serial_number: int
) -> None:
    if reason != "ca_compromise":
        return
    if not confirmed:
        raise HTTPValidationError(
            detail=_(
                "CA compromise is a catastrophic event. Set confirm_ca_compromise=true to proceed."
            ),
        )
    get_module_logger(__name__).warning(
        f"CA compromise revocation requested by {username} for certificate {serial_number}"
    )


@certificates_router.post(
    "/revoke",
    response_model=RevokeCertificateResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Revoke a certificate by serial number",
)
@crud_endpoint("certificate", "revoke")
async def revoke_certificate(
    request: RevokeCertificateRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    _require_ca_compromise_confirmation(
        request.reason,
        request.confirm_ca_compromise,
        username=current_user.username,
        serial_number=request.serial_number,
    )

    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:cert_revoke:{current_user.username}",
        max_requests=1,
        window_seconds=REVOKE_RATE_LIMIT_SECONDS,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before revoking another certificate."
            )
            % {"remaining": remaining},
        )

    ca_manager = get_internal_ca_manager()

    result = await ca_manager.revoke_certificate(
        serial_number=request.serial_number, reason=request.reason
    )

    if not result.get("success"):
        raise HTTPValidationError(detail=_("Operation failed"))

    try:
        await ca_manager.generate_all_crls()
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to regenerate CRLs after revocation of {request.serial_number}: {e}",
            exc_info=True,
        )
        await audit_logger.log_security_event(
            event_type="certificate_revoke_crl_publish_failed",
            username=current_user.username,
            details={
                "serial_number": request.serial_number,
                "reason": request.reason,
                "error": str(e),
                "remediation": "retry POST /admin/certificates/crl/regenerate",
            },
            severity="critical",
        )
        raise HTTPInternalError(
            detail=_(
                "Certificate marked revoked but CRL publish failed; retry CRL regeneration."
            )
        ) from e

    try:
        from ...certificates.est_enrollment import (
            ESTNotFoundError,
            revoke_est_certificate,
        )

        await revoke_est_certificate(
            str(request.serial_number),
            reason=request.reason,
            actor=current_user.username,
            ca_manager=ca_manager,
        )
    except ESTNotFoundError:
        pass
    except Exception as est_exc:
        get_module_logger(__name__).warning(
            "EST cascade revocation skipped for %s: %s",
            request.serial_number,
            est_exc,
        )

    if result.get("enforcement_pending"):
        retry_scheduled = result.get("enforcement_retry_scheduled", False)
        await audit_logger.log_security_event(
            event_type="certificate_revocation_enforcement_pending",
            username=current_user.username,
            details={
                "serial_number": request.serial_number,
                "retry_scheduled": retry_scheduled,
            },
            severity="high",
        )
        raise HTTPInternalError(
            detail=(
                _(
                    "Certificate revoked, but network access cleanup is pending. Gadnet will retry automatically."
                )
                if retry_scheduled
                else _(
                    "Certificate revoked, but network cleanup and scheduling its retry failed. Check system logs."
                )
            )
        )

    get_module_logger(__name__).info(
        f"Certificate {request.serial_number} revoked by {current_user.username} "
        f"- reason: {request.reason}"
    )

    await audit_logger.log_security_event(
        event_type="certificate_revoked",
        username=current_user.username,
        details={
            "serial_number": request.serial_number,
            "reason": request.reason,
            "ca_compromise_confirmed": request.confirm_ca_compromise,
        },
        severity="high",
    )

    return standard_response(
        data=result,
        message=_("Certificate %(serial_number)s revoked successfully")
        % {"serial_number": request.serial_number},
    )


@certificates_router.post(
    "/crl/regenerate",
    response_model=RegenerateCRLResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Manually regenerate all Certificate Revocation Lists",
)
@crud_endpoint("CRL", "regenerate")
async def regenerate_crls(current_user: User = Depends(require_roles(["admin"]))):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:crl_regenerate:{current_user.username}",
        max_requests=2,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before regenerating CRLs."
            )
            % {"remaining": remaining},
        )

    ca_manager = get_internal_ca_manager()
    result = await ca_manager.generate_all_crls()

    if not result.get("success"):
        raise HTTPInternalError(
            detail=_("CRL generation failed: %(errors)s")
            % {"errors": result.get("errors", [])}
        )

    await audit_logger.log_security_event(
        event_type="crl_regenerated",
        username=current_user.username,
        details={
            "crls_published": result.get("crls", []),
        },
        severity="medium",
    )

    return standard_response(data=result, message=_("CRLs regenerated successfully"))


@certificates_router.post(
    "/ca/backup",
    response_model=BackupCAResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Create encrypted backup of CA keys and certificates",
)
@crud_endpoint("CA backup", "create")
async def backup_ca_keys(
    request: BackupCARequest,
    response: Response,
    current_user: User = Depends(require_key_export_proof),
):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:ca_backup:{current_user.username}",
        max_requests=1,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before creating another CA backup."
            )
            % {"remaining": remaining},
        )

    ca_manager = get_internal_ca_manager()

    result = await ca_manager.backup_ca_keys(
        include_root=request.include_root,
        include_intermediate=request.include_intermediate,
    )

    if not result.get("success"):
        raise HTTPInternalError(detail=_("Operation failed"))

    get_module_logger(__name__).info(
        f"CA backup created by {current_user.username}: {result.get('backup_path')}"
    )

    await audit_logger.log_security_event(
        event_type="ca_backup_created",
        username=current_user.username,
        details={
            "backup_path": result.get("backup_path"),
            "backup_timestamp": result.get("timestamp"),
            "included": result.get("included", []),
            "include_root": request.include_root,
            "include_intermediate": request.include_intermediate,
        },
        severity="critical",
    )

    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"

    return standard_response(
        data={
            "backup_path": result.get("backup_path"),
            "backup_timestamp": result.get("timestamp"),
            "included": result.get("included", []),
        },
        message=_("CA backup created successfully"),
    )


@certificates_router.get(
    "/ca/backups",
    response_model=ListCABackupsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List available CA backups",
)
@crud_endpoint("CA backups", "list", audit_log=False)
async def list_ca_backups(current_user: User = Depends(require_roles(["admin"]))):
    ca_manager = get_internal_ca_manager()

    backups = await ca_manager.list_ca_backups()

    return {
        "backups": backups,
        "count": len(backups),
    }


@certificates_router.post(
    "/ca/restore/{backup_id}",
    response_model=RestoreCAResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Restore CA from a backup. Requires confirmation",
)
@crud_endpoint("CA restore", "restore")
async def restore_ca_backup(
    backup_id: str = Path(..., description="Backup identifier"),
    current_user: User = Depends(require_key_export_proof),
):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:ca_restore:{current_user.username}",
        max_requests=1,
        window_seconds=30,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before attempting another CA restore."
            )
            % {"remaining": remaining},
        )

    if not BACKUP_ID_PATTERN.match(backup_id):
        raise HTTPValidationError(
            detail=_(
                "Invalid backup_id format. Only alphanumeric characters, "
                "hyphens, underscores, and dots are allowed."
            ),
        )

    ca_manager = get_internal_ca_manager()

    result = await ca_manager.restore_ca_keys(backup_id)

    if not result.get("success"):
        raise HTTPInternalError(detail=_("Operation failed"))

    try:
        from ...routes.pki import clear_intermediate_key_cache

        clear_intermediate_key_cache()
    except Exception as cache_err:  # pragma: no cover
        get_module_logger(__name__).warning(
            f"Failed to clear OCSP key cache after CA restore: {cache_err}"
        )

    get_module_logger(__name__).info(
        f"CA restored from backup {backup_id} by {current_user.username}"
    )

    await audit_logger.log_security_event(
        event_type="ca_restored",
        username=current_user.username,
        details={
            "backup_id": backup_id,
            "restored_components": result.get("restored", []),
        },
        severity="critical",
    )

    return standard_response(
        data=result, message=_("CA restored successfully from backup")
    )


def _overview_expiry_severity(days: int) -> str:
    if days < 0:
        return "critical"
    if days < 30:
        return "high"
    return "medium" if days < 90 else "low"


@certificates_router.get(
    "/expiration/status",
    response_model=ExpirationStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get expiration status of all monitored certificates including CA",
)
@crud_endpoint("certificate expiration status", "get", audit_log=False)
async def get_expiration_status(current_user: User = Depends(require_roles(["admin"]))):
    from ...certificates.expiration_monitor import cert_expiration_monitor

    status_list = await cert_expiration_monitor.get_certificate_status()

    ca_manager = get_internal_ca_manager()

    now = datetime.now(UTC)

    for ca_type, ca_path, ca_name in [
        ("root_ca", ca_manager.root_ca_cert, "Root CA"),
        ("intermediate_ca", ca_manager.intermediate_ca_cert, "Intermediate CA"),
    ]:
        if ca_path.exists():
            try:
                async with aiofiles.open(ca_path, "rb") as f:
                    cert = x509.load_pem_x509_certificate(await f.read())
                expiry = cert.not_valid_after_utc
                days = (expiry - now).days
                status_list.append(
                    {
                        "name": ca_name,
                        "status": "expired" if days < 0 else "valid",
                        "days_until_expiry": days,
                        "expires_at": expiry.isoformat(),
                        "type": ca_type,
                        "severity": _overview_expiry_severity(days),
                    }
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Failed to read {ca_name} for expiration status: {e}",
                    exc_info=True,
                )
                status_list.append(
                    {
                        "name": ca_name,
                        "status": "error",
                        "error": _("Failed to read certificate details"),
                        "type": ca_type,
                    }
                )

    ledger = await ca_manager.list_certificates()
    for serial, record in ledger.get("certificates", {}).items():
        kind = record.get("certificate_type")
        if kind not in {
            "local_server",
            "local_imported",
            "server_custom",
            "csr_signed",
        }:
            continue
        if record.get("status") == "revoked":
            continue
        try:
            expiry = _parse_iso_datetime(record["expiry_date"])
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
        except (KeyError, AttributeError, ValueError, TypeError):
            continue
        days = (expiry - now).days
        status_list.append(
            {
                "name": record.get("common_name") or serial,
                "serial_number": serial,
                "status": "expired" if days < 0 else "valid",
                "days_until_expiry": days,
                "expires_at": expiry.isoformat(),
                "type": kind,
                "severity": _overview_expiry_severity(days),
            }
        )

    return {"certificates": status_list}


def _get_mtls_config_path() -> FilePath:
    from ...core.config import get_config

    config = get_config()
    if config.debug_mode:
        return FilePath("./config/mtls_enabled")
    return FilePath("/etc/gadnet/config/mtls_enabled")


def _read_mtls_override_text(path: FilePath) -> str | None:
    try:
        return path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return None


_MTLS_CHANGE_LOCK = asyncio.Lock()


class ToggleMTLSRequest(BaseModel):
    enabled: StrictBool


@certificates_router.get(
    "/mtls/status",
    response_model=MTLSStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get current mTLS configuration status",
)
@crud_endpoint("mTLS status", "get", audit_log=False)
async def get_mtls_status(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    from api.certificates import mtls_mode

    from ...core.config import get_config

    override = await asyncio.to_thread(mtls_mode.read_override, get_config().debug_mode)
    decision = mtls_mode.decision()
    if decision is None:
        decision = mtls_mode.MtlsDecision(
            bool(override), "override:on" if override else "undecided:off"
        )
    live_mode = request_client_certificate_mode(request)
    return {
        "mtls_enabled": decision.enabled,
        "mode": "CERT_OPTIONAL" if decision.enabled else "CERT_NONE",
        "override": override,
        "reason": decision.reason,
        "configured_mtls_enabled": decision.enabled if override is None else override,
        "live_mode": live_mode.name if live_mode is not None else None,
    }


@certificates_router.post(
    "/mtls/toggle",
    response_model=ToggleMTLSResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Toggle mTLS on/off. Schedules a server restart",
)
async def toggle_mtls(
    current_user: User = Depends(require_roles(["admin"])),
    preference: ToggleMTLSRequest | None = None,
):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:mtls_toggle:{current_user.username}",
        max_requests=1,
        window_seconds=30,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before toggling mTLS again."
            )
            % {"remaining": remaining},
        )

    async with _MTLS_CHANGE_LOCK:
        return await drain_owned(
            _apply_mtls_setting(current_user.username, preference),
            context="mTLS setting change",
        )


async def _apply_mtls_setting(username: str, preference: ToggleMTLSRequest | None):
    from ...certificates import mtls_mode
    from ...core.config import get_config

    logger = get_module_logger(__name__)
    config_path = _get_mtls_config_path()
    try:
        previous_override = await asyncio.to_thread(
            _read_mtls_override_text, config_path
        )
    except (OSError, UnicodeError) as exc:
        raise HTTPInternalError(detail=_("Failed to save mTLS setting")) from exc
    value = (previous_override or "").strip()
    decision = mtls_mode.decision()
    current_state = (
        value == "1" if value in ("0", "1") else bool(decision and decision.enabled)
    )
    new_state = preference.enabled if preference is not None else not current_state
    mode = "CERT_OPTIONAL" if new_state else "CERT_NONE"
    if preference is not None and value == ("1" if new_state else "0"):
        return standard_response(
            data={"mtls_enabled": new_state, "mode": mode, "restart_triggered": False},
            message=_(
                "No changes to save. Modify at least one field before submitting."
            ),
        )

    if new_state:
        ca_bundle = FilePath(get_config().security.CA_BUNDLE_PATH)
        if not ca_bundle.exists():
            raise HTTPValidationError(
                detail=_(
                    "Cannot enable mTLS: CA bundle not found. "
                    "Ensure CA infrastructure is initialized."
                ),
            )

    try:
        await asyncio.to_thread(
            write_override_atomic, config_path, "1" if new_state else "0"
        )
    except Exception as e:
        logger.error(f"Failed to write mTLS config: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Failed to save mTLS setting")) from e

    logger.info(f"mTLS {'ENABLED' if new_state else 'DISABLED'} by {username}")

    restart_scheduled = sys.platform != "win32"
    await audit_logger.log_security_event(
        event_type="mtls_toggled",
        username=username,
        details={
            "previous_state": current_state,
            "new_state": new_state,
            "mode": mode,
            "restart_scheduled": restart_scheduled,
        },
        severity="critical",
    )

    if restart_scheduled:
        from .system_control import schedule_detached_app_restart

        spawn_error = await schedule_detached_app_restart("mtls_toggle")
        if spawn_error is not None:
            await _rollback_mtls_override(
                config_path,
                current_state=current_state,
                previous_override=previous_override,
                new_state=new_state,
                username=username,
                restart_error=spawn_error,
            )
            raise HTTPInternalError(
                detail=_(
                    "mTLS toggle aborted: server restart could not be started. "
                    "Setting was rolled back to the previous state."
                ),
            )
    else:
        logger.info("Dev mode (Windows): mTLS setting saved, manual restart required")

    from .system_control import RESTART_STATUS_URL

    return standard_response(
        data={
            "mtls_enabled": new_state,
            "mode": mode,
            "restart_triggered": restart_scheduled,
            "restart_scheduled": restart_scheduled,
            "restart_status_url": RESTART_STATUS_URL if restart_scheduled else None,
        },
        message=(
            _("mTLS enabled — server restarting")
            if new_state
            else _("mTLS disabled — server restarting")
        ),
    )


async def _rollback_mtls_override(
    config_path: FilePath,
    *,
    current_state: bool,
    previous_override: str | None,
    new_state: bool,
    username: str,
    restart_error: str,
) -> None:
    logger = get_module_logger(__name__)
    try:
        if previous_override is None:
            await asyncio.to_thread(config_path.unlink, missing_ok=True)
        else:
            await asyncio.to_thread(
                write_override_atomic, config_path, previous_override
            )
        logger.warning(
            "mTLS toggle rolled back to previous state %s after restart failure",
            current_state,
        )
        await audit_logger.log_security_event(
            event_type="mtls_toggle_rollback",
            username=username,
            details={
                "previous_state": current_state,
                "attempted_state": new_state,
                "restart_stderr": restart_error[:200],
            },
            severity="high",
        )
    except Exception as rollback_err:
        logger.critical(
            "mTLS toggle rollback FAILED — flat file may be inconsistent: %s",
            rollback_err,
            exc_info=True,
        )
        await audit_logger.log_security_event(
            event_type="mtls_toggle_rollback_failed",
            username=username,
            details={
                "previous_state": current_state,
                "attempted_state": new_state,
                "rollback_error": str(rollback_err)[:200],
            },
            severity="critical",
        )


_LOCAL_CERT_WRITE_RPM = 30
_LOCAL_CERT_READ_RPM = 120


async def _enforce_local_cert_rate_limit(
    *, kind: str, max_per_minute: int, username: str
) -> None:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:local_cert:{kind}:{username}",
        max_requests=max_per_minute,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_("Rate limited. Please wait %(remaining)ss before retrying.")
            % {"remaining": remaining},
        )


def _record_to_list_item(record, *, now: datetime) -> LocalCertListItem:
    derived_status = record.status
    if (
        record.cert_expiry is not None
        and record.cert_expiry < now
        and record.status == "active"
    ):
        derived_status = "expired"
    try:
        serial = local_record_certificate_serial(record)
    except ValueError as exc:
        serial = record.cert_serial
        get_module_logger(__name__).warning(
            "Local certificate serial unavailable (record=%s): %s",
            record.record_id,
            type(exc).__name__,
        )
    return LocalCertListItem(
        record_id=record.record_id,
        domain=record.domain,
        ip=str(record.ip) if record.ip is not None else None,
        cert_serial=str(serial) if serial is not None else None,
        cert_expiry=record.cert_expiry,
        sync_algorithm=(
            record.signature_algorithm
            if record.auto_renew
            and not record.custom_domain
            and not record.imported
            and record.signature_algorithm != "dual"
            and record.status != "revoked"
            and serial is not None
            else None
        ),
        auto_renew=record.auto_renew,
        status=derived_status,
        created_at=record.created_at,
        last_renewed_at=record.last_renewed_at,
        created_by=record.created_by,
        extra_sans=list(record.extra_sans),
    )


@certificates_router.post(
    "/local/issue",
    response_model=IssueLocalCertResponse,
    responses=WRITE_RESPONSES
    | {409: {"description": "Domain or IP already used by another local record"}},
    status_code=status.HTTP_201_CREATED,
    summary="Issue a TLS cert for a local domain and register the A record",
)
async def issue_local_certificate(
    request: IssueLocalCertRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="issue",
        max_per_minute=_LOCAL_CERT_WRITE_RPM,
        username=current_user.username,
    )

    issuer = get_local_cert_issuer()
    try:
        result = await issuer.issue(
            domain=request.domain,
            ip=request.ip,
            validity_days=request.validity_days,
            extra_sans=request.extra_sans,
            auto_renew=request.auto_renew,
            actor=current_user.username,
            signature_algorithm=request.signature_algorithm,
            classical_key_algo=request.classical_key_algo,
        )
    except LocalCertConflictError as e:
        raise HTTPConflictError(detail=str(e)) from e
    except (LocalCertIPOutOfRangeError, LocalCertValidationError) as e:
        raise HTTPValidationError(detail=str(e)) from e
    except LocalCertIssuerError as e:
        raise HTTPInternalError(detail=str(e)) from e

    return IssueLocalCertResponse(
        record_id=result.record_id,
        serial_number=str(result.serial_number),
        fingerprint_sha256=result.fingerprint_sha256,
        expiry_date=result.expiry_date,
        cert_pem=result.cert_pem,
        key_pem=result.key_pem,
        download_url=(f"/admin/api/certificates/local/{result.serial_number}/download"),
        common_name=result.common_name,
        signature_algorithm=result.signature_algorithm,
        pq_cert_pem=result.pq_cert_pem,
        pq_key_pem=result.pq_key_pem,
        pq_expiry_date=result.pq_expiry_date,
    )


@certificates_router.post(
    "/local/renew/{serial_number}",
    response_model=RenewLocalCertResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Re-issue a cert for an existing local record",
)
async def renew_local_certificate(
    request: RenewLocalCertRequest,
    serial_number: int = Path(..., ge=1),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="renew",
        max_per_minute=_LOCAL_CERT_WRITE_RPM,
        username=current_user.username,
    )

    dns_manager = get_local_dns_manager()
    record = await dns_manager.get_by_serial(serial_number)
    if record is None:
        raise HTTPNotFoundError(
            detail=_("No local DNS record is paired with that certificate"),
        )

    issuer = get_local_cert_issuer()
    try:
        result = await issuer.renew(
            record_id=record.record_id,
            expected_serial=serial_number,
            revoke_old=request.revoke_old,
            actor=current_user.username,
            validity_days=request.validity_days,
        )
    except LocalCertNotFoundError as e:
        raise HTTPNotFoundError(detail=str(e)) from e
    except LocalCertIssuerError as e:
        raise HTTPInternalError(detail=str(e)) from e

    return RenewLocalCertResponse(
        record_id=result.record_id,
        serial_number=str(result.serial_number),
        fingerprint_sha256=result.fingerprint_sha256,
        expiry_date=result.expiry_date,
        cert_pem=result.cert_pem,
        key_pem=result.key_pem,
        download_url=(f"/admin/api/certificates/local/{result.serial_number}/download"),
        common_name=result.common_name,
        previous_serial=(
            str(result.previous_serial) if result.previous_serial else None
        ),
        previous_serial_revocation=result.previous_serial_revocation,
        signature_algorithm=result.signature_algorithm,
        pq_cert_pem=result.pq_cert_pem,
        pq_key_pem=result.pq_key_pem,
        pq_expiry_date=result.pq_expiry_date,
    )


@certificates_router.get(
    "/local/list",
    response_model=LocalCertListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List admin-defined local domain certs (newest first)",
)
@crud_endpoint("local certificates", "list", audit_log=False)
async def list_local_certificates(
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="list",
        max_per_minute=_LOCAL_CERT_READ_RPM,
        username=current_user.username,
    )

    dns_manager = get_local_dns_manager()
    records = await dns_manager.list_records()
    now = datetime.now(UTC)
    items = [_record_to_list_item(r, now=now) for r in records]
    items.sort(key=lambda i: i.created_at, reverse=True)

    return {"records": items, "total": len(items)}


@certificates_router.patch(
    "/local/records/{record_id}/address",
    response_model=LocalCertListItem,
    responses=WRITE_RESPONSES,
)
async def change_local_dns_address(
    request: LocalDnsAddressChange,
    record_id: str = Path(..., pattern=r"^[a-fA-F0-9-]{36}$"),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="dns_address",
        max_per_minute=_LOCAL_CERT_WRITE_RPM,
        username=current_user.username,
    )
    try:
        record = await get_local_cert_issuer().change_dns_address(
            record_id, request.previous_ip, request.ip
        )
    except LocalCertNotFoundError as e:
        raise HTTPNotFoundError(detail=str(e)) from e
    except LocalCertConflictError as e:
        raise HTTPConflictError(detail=str(e)) from e
    except LocalCertIPOutOfRangeError as e:
        raise HTTPValidationError(detail=str(e)) from e
    await _audit_committed_custom(
        event_type="local_dns_address_changed",
        severity="medium",
        username=current_user.username,
        details={"domain": record.domain, "ip": str(record.ip)},
    )
    return _record_to_list_item(record, now=datetime.now(UTC))


@certificates_router.delete(
    "/local/{serial_number}",
    response_model=RevokeCertificateResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Record not found"}},
    status_code=status.HTTP_200_OK,
    summary="Revoke a local cert; optionally drop the paired DNS record",
)
async def revoke_local_certificate(
    serial_number: int = Path(..., ge=1),
    also_remove_dns_record: bool = Query(
        True,
        description=(
            "Default true: drop the paired A record from Unbound after revoke. "
            "Set false to keep the record (e.g. if a replacement cert will be "
            "issued under the same name)."
        ),
    ),
    reason: str = Query(
        "superseded",
        pattern=(
            "^(unspecified|key_compromise|ca_compromise|affiliation_changed"
            "|superseded|cessation_of_operation)$"
        ),
    ),
    confirm_ca_compromise: bool = Query(
        False, description="Required true when reason=ca_compromise."
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    _require_ca_compromise_confirmation(
        reason,
        confirm_ca_compromise,
        username=current_user.username,
        serial_number=serial_number,
    )
    await _enforce_local_cert_rate_limit(
        kind="revoke",
        max_per_minute=_LOCAL_CERT_WRITE_RPM,
        username=current_user.username,
    )

    issuer = get_local_cert_issuer()
    try:
        result = await issuer.revoke_and_cleanup(
            serial=serial_number,
            also_remove_dns_record=also_remove_dns_record,
            reason=reason,
            actor=current_user.username,
        )
    except LocalCertNotFoundError as e:
        raise HTTPNotFoundError(detail=str(e)) from e
    except LocalCertIssuerError as e:
        raise HTTPInternalError(detail=str(e)) from e

    return standard_response(
        data=result,
        message=_("Local certificate %(serial_number)s revoked successfully")
        % {"serial_number": serial_number},
    )


_LOCAL_IMPORT_MAX_BYTES = 16 * 1024


@certificates_router.post(
    "/local/import-sign",
    response_model=ImportLocalCertResponse,
    responses=WRITE_RESPONSES
    | {409: {"description": "Domain or IP already used by another local record"}},
    status_code=status.HTTP_200_OK,
    summary="Re-issue a chain cert from an admin-uploaded self-signed cert",
)
async def import_local_certificate(
    cert_file: UploadFile = File(
        ...,
        description="PEM-encoded self-signed cert (.pem/.crt/.cer), max 16 KiB.",
    ),
    ip: str = Form(
        ...,
        description="IPv4 address inside one of the configured zone subnets.",
    ),
    validity_days: int = Form(
        47,
        ge=1,
        le=100,
        description="New cert validity in days (1-100, default 47).",
    ),
    extra_sans: str = Form(
        "",
        description="Comma-separated additional SAN DNS names (optional).",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="import_sign",
        max_per_minute=_LOCAL_CERT_WRITE_RPM,
        username=current_user.username,
    )

    cert_bytes = await cert_file.read(_LOCAL_IMPORT_MAX_BYTES + 1)
    if len(cert_bytes) > _LOCAL_IMPORT_MAX_BYTES:
        raise HTTPValidationError(
            detail=_("Certificate file too large (max %(max)d bytes)")
            % {"max": _LOCAL_IMPORT_MAX_BYTES},
        )
    if not cert_bytes:
        raise HTTPValidationError(detail=_("Empty certificate file"))

    try:
        cert_pem = cert_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise HTTPValidationError(
            detail=_("Certificate must be PEM (UTF-8 text)")
        ) from e

    try:
        ipv4 = IPv4Address(ip.strip())
    except (AddressValueError, ValueError) as e:
        raise HTTPValidationError(
            detail=_("IPv4 address is invalid: %(err)s") % {"err": e},
        ) from e

    parsed_extras = (
        [s.strip() for s in extra_sans.split(",") if s.strip()] if extra_sans else []
    )
    if len(parsed_extras) > 10:
        raise HTTPValidationError(
            detail=_("Too many extra SANs (max 10)"),
        )

    issuer = get_local_cert_issuer()
    try:
        result = await issuer.import_and_sign(
            cert_pem=cert_pem,
            ip=ipv4,
            validity_days=validity_days,
            extra_sans=parsed_extras,
            actor=current_user.username,
        )
    except LocalCertConflictError as e:
        raise HTTPConflictError(detail=str(e)) from e
    except (LocalCertIPOutOfRangeError, LocalCertValidationError) as e:
        raise HTTPValidationError(detail=str(e)) from e
    except LocalCertIssuerError as e:
        raise HTTPValidationError(detail=str(e)) from e

    return ImportLocalCertResponse(
        record_id=result.record_id,
        serial_number=str(result.serial_number),
        fingerprint_sha256=result.fingerprint_sha256,
        expiry_date=result.expiry_date,
        cert_pem=result.cert_pem,
        download_url=(f"/admin/api/certificates/local/{result.serial_number}/download"),
        common_name=result.common_name,
    )


@certificates_router.get(
    "/local/{serial_number}/download",
    responses=ADMIN_RESPONSES
    | {404: {"description": "Certificate not found"}}
    | {
        200: media_response(
            "Local certificate in the requested format.",
            binary=("application/pkix-cert", "application/x-pem-file"),
        )
    },
    status_code=status.HTTP_200_OK,
    summary="Download the public cert for an admin-defined local domain",
    response_class=Response,
)
async def download_local_certificate(
    response: Response,
    serial_number: int = Path(..., ge=1),
    fmt: str = Query("pem", pattern="^(pem|der)$"),
    bundle: str = Query("leaf", pattern="^(leaf|chain|fullchain)$"),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="download",
        max_per_minute=_LOCAL_CERT_READ_RPM,
        username=current_user.username,
    )

    dns_manager = get_local_dns_manager()
    record = await dns_manager.get_by_serial(serial_number)
    if record is None:
        raise HTTPNotFoundError(
            detail=_("No local DNS record is paired with that certificate"),
        )
    if not record.cert_pem:
        raise HTTPNotFoundError(detail=_("Certificate PEM is not available"))

    ca_manager = get_internal_ca_manager()

    await audit_logger.log_security_event(
        event_type="local_cert_download",
        username=current_user.username,
        details={
            "record_id": record.record_id,
            "domain": record.domain,
            "serial_number": serial_number,
            "format": fmt,
            "bundle": bundle,
        },
        severity="low",
    )

    if fmt == "pem":
        pem = await asyncio.to_thread(
            _build_download_bundle, record.cert_pem, bundle, ca_manager
        )
        suffix = "pem" if bundle == "leaf" else f"{bundle}.pem"
        return Response(
            content=pem,
            media_type="application/x-pem-file",
            headers={
                "Content-Disposition": f'attachment; filename="local-{serial_number}.{suffix}"'
            },
        )

    leaf_pem = _split_leaf_pem(record.cert_pem)
    cert = x509.load_pem_x509_certificate(leaf_pem.encode())
    der = cert.public_bytes(serialization.Encoding.DER)
    return Response(
        content=der,
        media_type="application/pkix-cert",
        headers={
            "Content-Disposition": f'attachment; filename="local-{serial_number}.der"'
        },
    )


_CUSTOM_CERT_WRITE_RPM = 10
_CUSTOM_CERT_READ_RPM = 120
_CUSTOM_CSR_MAX_BYTES = 16 * 1024
_CUSTOM_CERT_REGISTRY_TTL_SECONDS = 100 * 86400 + 30 * 86400


def _custom_cert_key(serial_number: int) -> str:
    return f"cert:custom:{serial_number}"


def _split_leaf_pem(chain_pem: str) -> str:
    first = chain_pem.find("-----BEGIN CERTIFICATE-----")
    if first < 0:
        return chain_pem
    second = chain_pem.find("-----BEGIN CERTIFICATE-----", first + 1)
    return chain_pem if second <= 0 else chain_pem[:second]


def _leaf_certificate_identity(cert_pem: str) -> tuple[int, str]:
    leaf = x509.load_pem_x509_certificate(_split_leaf_pem(cert_pem).encode())
    return leaf.serial_number, leaf.fingerprint(hashes.SHA256()).hex()


def _build_pem_bundle(chain_pem: str, bundle: str, root_ca_path) -> str:
    leaf_pem = _split_leaf_pem(chain_pem)
    intermediate_pem = (
        chain_pem[len(leaf_pem) :] if len(chain_pem) > len(leaf_pem) else ""
    )
    if bundle == "leaf":
        return leaf_pem
    if bundle == "chain":
        return leaf_pem + intermediate_pem
    try:
        root_pem = FilePath(root_ca_path).read_text()
    except OSError as e:
        get_module_logger(__name__).error(
            "Root CA file %s missing while building fullchain bundle", root_ca_path
        )
        raise HTTPInternalError(
            detail=_(
                "Root CA file missing on disk; fullchain bundle cannot be assembled."
            )
        ) from e
    return leaf_pem + intermediate_pem + root_pem


def _build_download_bundle(chain_pem: str, bundle: str, ca: InternalCAManager) -> str:
    if bundle == "leaf":
        return _split_leaf_pem(chain_pem)
    try:
        leaf = x509.load_pem_x509_certificate(_split_leaf_pem(chain_pem).encode())
        candidates = (
            (ca.intermediate_ca_cert, ca.root_ca_cert),
            (ca.pq_intermediate_ca_cert, ca.pq_root_ca_cert),
        )
        for intermediate_path, root_path in candidates:
            try:
                intermediate = x509.load_pem_x509_certificate(
                    intermediate_path.read_bytes()
                )
                leaf.verify_directly_issued_by(intermediate)
            except (OSError, ValueError, InvalidSignature, UnsupportedAlgorithm):
                continue
            canonical_chain = leaf.public_bytes(serialization.Encoding.PEM).decode()
            canonical_chain += intermediate.public_bytes(
                serialization.Encoding.PEM
            ).decode()
            result = _build_pem_bundle(canonical_chain, bundle, root_path)
            if bundle == "fullchain":
                root = x509.load_pem_x509_certificates(result.encode())[-1]
                intermediate.verify_directly_issued_by(root)
            return result
    except (OSError, ValueError, InvalidSignature, UnsupportedAlgorithm) as exc:
        get_module_logger(__name__).error(
            "Configured certificate download chain is inconsistent: %s",
            type(exc).__name__,
        )
        raise HTTPInternalError(detail=_("Operation failed")) from exc
    return _build_retained_download_bundle(chain_pem, bundle, ca)


def _build_retained_download_bundle(
    chain_pem: str, bundle: str, ca: InternalCAManager
) -> str:
    try:
        certificates = x509.load_pem_x509_certificates(chain_pem.encode())
        leaf, intermediate = certificates[:2]
        leaf.verify_directly_issued_by(intermediate)
        for root_path in (ca.root_ca_cert, ca.pq_root_ca_cert):
            try:
                root = x509.load_pem_x509_certificate(root_path.read_bytes())
                intermediate.verify_directly_issued_by(root)
            except (OSError, ValueError, InvalidSignature, UnsupportedAlgorithm):
                continue
            selected = [leaf, intermediate]
            if bundle == "fullchain":
                selected.append(root)
            return "".join(
                cert.public_bytes(serialization.Encoding.PEM).decode()
                for cert in selected
            )
    except (ValueError, InvalidSignature, UnsupportedAlgorithm) as exc:
        get_module_logger(__name__).error(
            "Retained certificate download chain is inconsistent: %s",
            type(exc).__name__,
        )
    raise HTTPInternalError(detail=_("Operation failed"))


async def _audit_committed_custom(
    *, event_type: str, username: str, details: dict[str, Any], severity: str
) -> None:
    try:
        await audit_logger.log_security_event(
            event_type=event_type, username=username, details=details, severity=severity
        )
    except Exception as exc:
        get_module_logger(__name__).error(
            "Committed custom certificate audit failed (event=%s, serial=%s): %s",
            event_type,
            details.get("serial_number"),
            type(exc).__name__,
        )


async def _register_optional_custom_dns(
    request: IssueCustomCertRequest,
    issued: IssueCustomCertResponse,
    actor: str,
    *,
    classical_key_algo: str | None,
) -> tuple[bool, str | None]:
    if not request.register_dns or request.register_dns_ip is None:
        return False, None
    from ...certificates.algorithms import parse_signature_algorithm

    warning = _("DNS A-record could not be activated; cert was issued.")
    try:
        record = LocalDnsRecord(
            custom_domain=True,
            domain=request.domain,
            ip=request.register_dns_ip,
            cert_serial=int(issued.serial_number),
            cert_expiry=issued.expiry_date,
            cert_pem=issued.cert_pem,
            pq_cert_pem=issued.pq_cert_pem,
            pq_cert_expiry=issued.pq_expiry_date,
            signature_algorithm=parse_signature_algorithm(
                issued.signature_algorithm
            ).value,
            classical_key_algo=classical_key_algo,
            auto_renew=False,
            created_by=actor,
            status="active",
        )
        manager = get_local_dns_manager()
        await manager.add_record(record)
    except ValueError as exc:
        return False, str(exc)
    except Exception as exc:
        get_module_logger(__name__).error(
            "Optional custom DNS add failed (serial=%s): %s",
            issued.serial_number,
            type(exc).__name__,
        )
        return False, warning
    try:
        if await manager.reload() is True:
            return True, None
    except Exception as exc:
        get_module_logger(__name__).error(
            "Optional custom DNS reload failed (serial=%s): %s",
            issued.serial_number,
            type(exc).__name__,
        )
    get_module_logger(__name__).warning(
        "Optional custom DNS activation unconfirmed; record retained (serial=%s)",
        issued.serial_number,
    )
    return False, warning


async def _store_custom_cert_record(
    *,
    serial_number: int,
    cert_pem: str,
    common_name: str,
    cert_type: str,
    issued_by: str,
    expiry_iso: str,
    pq_cert_pem: str | None = None,
    signature_algorithm: str = "classical",
) -> None:
    record = {
        "serial_number": str(serial_number),
        "common_name": common_name,
        "cert_type": cert_type,
        "issued_by": issued_by,
        "issued_at": datetime.now(UTC).isoformat(),
        "expiry_date": expiry_iso,
        "cert_pem": cert_pem,
        "signature_algorithm": signature_algorithm,
    }
    if pq_cert_pem is not None:
        record["pq_cert_pem"] = pq_cert_pem
    if (
        await db.set_durable(
            _custom_cert_key(serial_number),
            record,
            expire=_CUSTOM_CERT_REGISTRY_TTL_SECONDS,
        )
        is not True
    ):
        raise RuntimeError("Custom certificate registry write was not confirmed")


async def _rollback_custom_leaf(serial: int, actor: str, *, pq: bool) -> bool:
    try:
        ca = get_internal_ca_manager()
        result = await ca.revoke_certificate(
            serial, reason="cessation_of_operation", actor=actor
        )
        if (
            result.get("success") is not True
            or result.get("enforcement_pending") is not False
        ):
            return False
        if pq:
            return await ca.generate_pq_crl() is True
        crls = await ca.generate_all_crls()
        return crls.get("success") is True
    except Exception as exc:
        get_module_logger(__name__).error(
            "Custom certificate rollback failed (serial=%s): %s",
            serial,
            type(exc).__name__,
        )
        return False


async def _store_custom_cert_record_or_revoke(
    *,
    serial_number: int,
    cert_pem: str,
    common_name: str,
    cert_type: str,
    issued_by: str,
    expiry_iso: str,
    is_pq: bool,
    pq_cert_pem: str | None = None,
) -> None:
    try:
        await _store_custom_cert_record(
            serial_number=serial_number,
            cert_pem=cert_pem,
            common_name=common_name,
            cert_type=cert_type,
            issued_by=issued_by,
            expiry_iso=expiry_iso,
            pq_cert_pem=pq_cert_pem,
            signature_algorithm=(
                "pq" if is_pq else ("dual" if pq_cert_pem is not None else "classical")
            ),
        )
    except (Exception, asyncio.CancelledError) as e:
        get_module_logger(__name__).error(
            f"Custom-cert registry write failed for serial {serial_number}: {e}",
            exc_info=True,
        )

        async def rollback() -> bool:
            revoked = await _rollback_custom_leaf(serial_number, issued_by, pq=is_pq)
            pq_serial = None
            if pq_cert_pem is not None:
                try:
                    pq_serial = x509.load_pem_x509_certificate(
                        pq_cert_pem.encode()
                    ).serial_number
                except ValueError:
                    revoked = False
                    get_module_logger(__name__).error(
                        "Custom dual rollback cannot identify its PQ leaf (serial=%s)",
                        serial_number,
                    )
                else:
                    pq_revoked = await _rollback_custom_leaf(
                        pq_serial, issued_by, pq=True
                    )
                    revoked = pq_revoked and revoked
            try:
                await audit_logger.log_security_event(
                    event_type="custom_cert_registry_write_failed",
                    username=issued_by,
                    details={
                        "serial_number": str(serial_number),
                        "pq_serial_number": (
                            str(pq_serial) if pq_serial is not None else None
                        ),
                        "common_name": common_name,
                        "cert_type": cert_type,
                        "rolled_back": revoked,
                        "error": str(e)[:200],
                    },
                    severity="high",
                )
            except Exception as audit_exc:
                get_module_logger(__name__).error(
                    "Custom registry rollback audit failed (serial=%s): %s",
                    serial_number,
                    type(audit_exc).__name__,
                )
            return revoked

        revoked = await drain_owned(
            rollback(), context=f"custom-registry:{serial_number}"
        )
        if isinstance(e, asyncio.CancelledError):
            raise
        raise HTTPInternalError(
            detail=(
                _(
                    "Certificate registry write failed; the issued certificate was "
                    "revoked. Please retry."
                )
                if revoked
                else _(
                    "Certificate registry write failed and the certificate could not "
                    "be rolled back; revoke it manually from the Issued tab."
                )
            )
        ) from e


async def _load_custom_cert_record(serial_number: int) -> dict[str, Any] | None:
    raw = await db.get(_custom_cert_key(serial_number))
    if raw is None:
        return None
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        record = json.loads(raw) if isinstance(raw, str) else raw
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("cert_pem"), str)
            or not record["cert_pem"].strip()
        ):
            raise ValueError("Custom certificate registry structure is invalid")
        return record
    except (TypeError, ValueError) as exc:
        get_module_logger(__name__).error(
            "Corrupt custom-cert record (serial=%s): %s",
            serial_number,
            type(exc).__name__,
        )
        raise HTTPInternalError(detail=_("Operation failed")) from exc


@certificates_router.post(
    "/custom/issue",
    response_model=IssueCustomCertResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Issue an internal-CA-signed cert for an admin-supplied FQDN",
)
async def issue_custom_certificate(
    request: IssueCustomCertRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="custom_issue",
        max_per_minute=_CUSTOM_CERT_WRITE_RPM,
        username=current_user.username,
    )

    from api.certificates.algorithms import (
        parse_classical_key_algo,
        parse_signature_algorithm,
    )
    from api.certificates.issuer import IssueLeafRequest, issue_leaf

    sig_algo = parse_signature_algorithm(request.signature_algorithm)
    key_algo = (
        parse_classical_key_algo(request.classical_key_algo)
        if request.classical_key_algo
        else None
    )

    issue_result = await issue_leaf(
        IssueLeafRequest(
            common_name=request.domain,
            san_domains=request.san_domains,
            san_ips=request.san_ips,
            validity_days=request.validity_days,
            signature_algorithm=sig_algo,
            classical_key_algo=key_algo,
            certificate_type="server_custom",
            include_default_sans=False,
            issued_by=current_user.username,
        )
    )

    if not issue_result.success:
        raise HTTPValidationError(detail="; ".join(issue_result.errors))

    from api.certificates.algorithms import SignatureAlgorithm

    if sig_algo is SignatureAlgorithm.PQ:
        cert_pem = issue_result.pq_cert_pem or ""
        primary_key_pem = issue_result.pq_key_pem or ""
        primary_common_name = issue_result.pq_common_name or request.domain
        expiry_iso = issue_result.pq_expiry or datetime.now(UTC).isoformat()
    else:
        cert_pem = issue_result.classical_cert_pem or ""
        primary_key_pem = issue_result.classical_key_pem or ""
        primary_common_name = issue_result.classical_common_name or request.domain
        expiry_iso = issue_result.classical_expiry or datetime.now(UTC).isoformat()

    leaf_serial_number, fingerprint = _leaf_certificate_identity(cert_pem)
    serial_number = (
        leaf_serial_number
        if sig_algo is SignatureAlgorithm.PQ
        else int(issue_result.classical_serial_number or 0)
    )

    pq_cert_pem = (
        issue_result.pq_cert_pem if sig_algo is SignatureAlgorithm.DUAL else None
    )
    pq_key_pem = (
        issue_result.pq_key_pem if sig_algo is SignatureAlgorithm.DUAL else None
    )
    pq_expiry_iso = (
        issue_result.pq_expiry if sig_algo is SignatureAlgorithm.DUAL else None
    )

    await _store_custom_cert_record_or_revoke(
        serial_number=serial_number,
        cert_pem=cert_pem,
        common_name=primary_common_name,
        cert_type="server_custom",
        issued_by=current_user.username,
        expiry_iso=expiry_iso,
        is_pq=sig_algo is SignatureAlgorithm.PQ,
        pq_cert_pem=pq_cert_pem,
    )

    result = IssueCustomCertResponse(
        serial_number=str(serial_number),
        fingerprint_sha256=fingerprint,
        expiry_date=_parse_iso_datetime(expiry_iso),
        cert_pem=cert_pem,
        key_pem=primary_key_pem,
        common_name=primary_common_name,
        download_url=f"/admin/api/certificates/custom/{serial_number}/download",
        dns_record_registered=False,
        dns_warning=None,
        signature_algorithm=sig_algo.value,
        pq_cert_pem=pq_cert_pem,
        pq_key_pem=pq_key_pem,
        pq_expiry_date=(_parse_iso_datetime(pq_expiry_iso) if pq_expiry_iso else None),
    )
    dns_record_registered, dns_warning = await _register_optional_custom_dns(
        request,
        result,
        current_user.username,
        classical_key_algo=key_algo.value if key_algo is not None else None,
    )
    result.dns_record_registered = dns_record_registered
    result.dns_warning = dns_warning

    await _audit_committed_custom(
        event_type="custom_domain_cert_issued",
        username=current_user.username,
        details={
            "serial_number": str(serial_number),
            "common_name": primary_common_name,
            "san_domains": list(request.san_domains),
            "san_ips": list(request.san_ips),
            "validity_days": request.validity_days,
            "fingerprint_sha256": fingerprint,
            "dns_record_registered": dns_record_registered,
            "dns_warning": dns_warning,
            "signature_algorithm": sig_algo.value,
            "pq_issued": pq_cert_pem is not None,
        },
        severity="medium",
    )

    return result


@certificates_router.post(
    "/custom/sign-csr",
    response_model=SignCSRResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Sign an externally-generated CSR with the internal CA",
)
async def sign_custom_csr(
    csr_file: UploadFile = File(
        ...,
        description="PEM-encoded CSR (.csr or .pem), max 16 KiB.",
    ),
    validity_days: int = Form(
        47,
        ge=1,
        le=100,
        description="Cert validity in days (1-100, default 47).",
    ),
    signature_algorithm: str = Form(
        "classical",
        pattern="^(classical|pq)$",
        description=(
            "'classical' signs the CSR with the EC Intermediate CA; "
            "'pq' signs it with the ML-DSA-65 Intermediate (leaf's own key, "
            "carried by the CSR, is unchanged)."
        ),
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="custom_sign_csr",
        max_per_minute=_CUSTOM_CERT_WRITE_RPM,
        username=current_user.username,
    )

    csr_bytes = await csr_file.read(_CUSTOM_CSR_MAX_BYTES + 1)
    if len(csr_bytes) > _CUSTOM_CSR_MAX_BYTES:
        raise HTTPValidationError(
            detail=_("CSR file too large (max %(max)d bytes)")
            % {"max": _CUSTOM_CSR_MAX_BYTES},
        )
    if not csr_bytes:
        raise HTTPValidationError(detail=_("Empty CSR file"))

    try:
        csr_pem = csr_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise HTTPValidationError(detail=_("CSR must be PEM (UTF-8 text)")) from e

    from api.certificates.algorithms import (
        SignatureAlgorithm,
        parse_signature_algorithm,
        pq_supported,
    )

    sig_algo = parse_signature_algorithm(signature_algorithm)
    if sig_algo is SignatureAlgorithm.PQ and not pq_supported():
        raise HTTPValidationError(
            detail=_(
                "PQ chain unavailable — enable CA_PQ_ENABLED and provision "
                "the ML-DSA-65 Intermediate, then retry."
            ),
        )

    ca_manager = get_internal_ca_manager()
    result = await ca_manager.sign_csr(
        csr_pem=csr_pem,
        validity_days=validity_days,
        signature_algorithm=sig_algo,
    )

    if not result.get("success"):
        errors = result.get("errors") or [_("Operation failed")]
        raise HTTPValidationError(detail="; ".join(errors))

    cert_pem = result["certificate"]
    expiry_iso = result["expiry_date"]
    serial_number, fingerprint = _leaf_certificate_identity(cert_pem)

    await _store_custom_cert_record_or_revoke(
        serial_number=serial_number,
        cert_pem=cert_pem,
        common_name=result["common_name"],
        cert_type="csr_signed",
        issued_by=current_user.username,
        expiry_iso=expiry_iso,
        is_pq=sig_algo is SignatureAlgorithm.PQ,
    )

    await _audit_committed_custom(
        event_type="custom_csr_signed",
        username=current_user.username,
        details={
            "serial_number": str(serial_number),
            "common_name": result["common_name"],
            "validity_days": validity_days,
            "csr_size_bytes": len(csr_bytes),
            "fingerprint_sha256": fingerprint,
            "signature_algorithm": sig_algo.value,
        },
        severity="medium",
    )

    return SignCSRResponse(
        serial_number=str(serial_number),
        fingerprint_sha256=fingerprint,
        expiry_date=_parse_iso_datetime(expiry_iso),
        cert_pem=cert_pem,
        common_name=result["common_name"],
        download_url=f"/admin/api/certificates/custom/{serial_number}/download",
        signature_algorithm=sig_algo.value,
    )


@certificates_router.get(
    "/custom/{serial_number}/download",
    responses=ADMIN_RESPONSES
    | {404: {"description": "Certificate not found"}}
    | {
        200: media_response(
            "Custom certificate in the requested format.",
            binary=("application/pkix-cert", "application/x-pem-file"),
        )
    },
    status_code=status.HTTP_200_OK,
    summary="Re-download a previously-issued custom-domain or CSR-signed cert",
    response_class=Response,
)
async def download_custom_certificate(
    response: Response,
    serial_number: int = Path(..., ge=1),
    fmt: str = Query("pem", pattern="^(pem|der)$"),
    bundle: str = Query("leaf", pattern="^(leaf|chain|fullchain)$"),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_local_cert_rate_limit(
        kind="custom_download",
        max_per_minute=_CUSTOM_CERT_READ_RPM,
        username=current_user.username,
    )

    record = await _load_custom_cert_record(serial_number)
    if record is None:
        raise HTTPNotFoundError(detail=_("Custom certificate not found"))

    chain_pem = record["cert_pem"]
    ca_manager = get_internal_ca_manager()

    await audit_logger.log_security_event(
        event_type="custom_cert_download",
        username=current_user.username,
        details={
            "serial_number": str(serial_number),
            "common_name": record.get("common_name"),
            "cert_type": record.get("cert_type"),
            "format": fmt,
            "bundle": bundle,
        },
        severity="low",
    )

    if fmt == "pem":
        pem = await asyncio.to_thread(
            _build_download_bundle, chain_pem, bundle, ca_manager
        )
        suffix = "pem" if bundle == "leaf" else f"{bundle}.pem"
        return Response(
            content=pem,
            media_type="application/x-pem-file",
            headers={
                "Content-Disposition": f'attachment; filename="custom-{serial_number}.{suffix}"'
            },
        )

    leaf_pem = _split_leaf_pem(chain_pem)
    cert = x509.load_pem_x509_certificate(leaf_pem.encode())
    der = cert.public_bytes(serialization.Encoding.DER)
    return Response(
        content=der,
        media_type="application/pkix-cert",
        headers={
            "Content-Disposition": f'attachment; filename="custom-{serial_number}.der"'
        },
    )


def _custom_ledger_identity(row: Any, common_name: str) -> bool:
    return (
        isinstance(row, dict)
        and row.get("status") in ("active", "revoked")
        and isinstance(row.get("common_name"), str)
        and bool(common_name)
        and row["common_name"].strip().casefold().rstrip(".") == common_name
    )


def _custom_leaf_common_name(leaf: x509.Certificate) -> str:
    names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names) != 1 or not isinstance(names[0].value, str):
        raise ValueError("Custom certificate common name is inconsistent")
    name = names[0].value.strip().casefold().rstrip(".")
    if not name:
        raise ValueError("Custom certificate common name is empty")
    return name


def _verify_custom_issuer(leaf: x509.Certificate, issuer_path: FilePath) -> None:
    issuer = x509.load_pem_x509_certificate(issuer_path.read_bytes())
    leaf.verify_directly_issued_by(issuer)


async def _resolve_custom_revocation_serial(serial: int, record: dict[str, Any]) -> int:
    try:
        ca = get_internal_ca_manager()
        name = record.get("common_name")
        if not isinstance(name, str):
            raise ValueError("Custom registry name is missing")
        name = name.strip().casefold().rstrip(".")
        body = record.get("cert_pem")
        if not isinstance(body, str):
            raise ValueError("Custom registry certificate is missing")
        leaf = x509.load_pem_x509_certificate(body.encode())
        if _custom_leaf_common_name(leaf) != name:
            raise ValueError("Custom registry certificate name is inconsistent")
        if leaf.serial_number == serial:
            if not _custom_ledger_identity(
                await ca.get_certificate_by_serial(serial), name
            ):
                raise ValueError("CA did not confirm the custom registry identity")
            return serial
        historical = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
        row = await ca.get_certificate_by_serial(leaf.serial_number)
        if (
            historical != serial
            or not _custom_ledger_identity(row, name)
            or not isinstance(row, dict)
            or row.get("issuer") != "pq_intermediate"
        ):
            raise ValueError("CA did not confirm the historical custom PQ reference")
        await asyncio.to_thread(_verify_custom_issuer, leaf, ca.pq_intermediate_ca_cert)
        return leaf.serial_number
    except Exception as exc:
        get_module_logger(__name__).error(
            "Custom revocation identity unconfirmed (reference=%s): %s",
            serial,
            type(exc).__name__,
        )
        raise HTTPInternalError(detail=_("Operation failed")) from exc


async def _resolve_custom_secondary_serial(
    record: dict[str, Any], primary: int
) -> int | None:
    try:
        body = record.get("pq_cert_pem")
        if body is None:
            if record.get("signature_algorithm") == "dual":
                raise ValueError("Custom dual secondary receipt is missing")
            return None
        if record.get("signature_algorithm") not in (None, "classical", "dual"):
            raise ValueError("Custom dual receipt algorithm is inconsistent")
        ca = get_internal_ca_manager()
        name = record["common_name"].strip().casefold().rstrip(".")
        first = x509.load_pem_x509_certificate(record["cert_pem"].encode())
        second = x509.load_pem_x509_certificate(body.encode())
        first_row = await ca.get_certificate_by_serial(primary)
        second_row = await ca.get_certificate_by_serial(second.serial_number)
        if (
            first.serial_number != primary
            or second.serial_number == primary
            or _custom_leaf_common_name(first) != name
            or _custom_leaf_common_name(second) != name
            or not _custom_ledger_identity(first_row, name)
            or not isinstance(first_row, dict)
            or first_row.get("issuer", "intermediate") != "intermediate"
            or not _custom_ledger_identity(second_row, name)
            or not isinstance(second_row, dict)
            or second_row.get("issuer") != "pq_intermediate"
        ):
            raise ValueError("Custom dual receipt identity is inconsistent")
        await asyncio.to_thread(_verify_custom_issuer, first, ca.intermediate_ca_cert)
        await asyncio.to_thread(
            _verify_custom_issuer, second, ca.pq_intermediate_ca_cert
        )
        return second.serial_number
    except Exception as exc:
        get_module_logger(__name__).error(
            "Custom dual receipt unconfirmed (serial=%s): %s",
            primary,
            type(exc).__name__,
        )
        raise HTTPInternalError(detail=_("Operation failed")) from exc


async def _revoke_custom_ca(
    serial: int, reason: str, actor: str, *, secondary_serial: int | None = None
) -> None:
    ca = get_internal_ca_manager()

    async def withdraw() -> None:
        confirmed = True
        targets = (serial,) if secondary_serial is None else (serial, secondary_serial)
        for target in targets:
            try:
                result = await ca.revoke_certificate(
                    serial_number=target, reason=reason, actor=actor
                )
                if secondary_serial is None:
                    if result.get("success") is not True:
                        raise HTTPValidationError(detail=_("Operation failed"))
                    if result.get("enforcement_pending") is not False:
                        raise HTTPInternalError(detail=_("Operation failed"))
                else:
                    row = await ca.get_certificate_by_serial(target)
                    confirmed = confirmed and (
                        result.get("success") is True
                        and result.get("enforcement_pending") is False
                        and isinstance(row, dict)
                        and row.get("status") == "revoked"
                    )
            except Exception as exc:
                if secondary_serial is None:
                    raise
                confirmed = False
                get_module_logger(__name__).error(
                    "Custom pair withdrawal unconfirmed (serial=%s): %s",
                    target,
                    type(exc).__name__,
                )
        try:
            await _publish_custom_crls(ca, serial, reason, actor)
        except Exception:
            if confirmed:
                raise
        if not confirmed:
            raise HTTPInternalError(detail=_("Operation failed"))

    await drain_owned(withdraw(), context=f"custom-revoke:{serial}")


async def _publish_custom_crls(
    ca: InternalCAManager, serial: int, reason: str, actor: str
) -> None:
    try:
        crls = await ca.generate_all_crls()
        if crls.get("success") is not True or any(
            name in crls and crls[name].get("success") is not True
            for name in ("pq_intermediate_crl", "pq_root_crl")
        ):
            raise RuntimeError("Custom certificate CRL publication was not confirmed")
    except Exception as exc:
        get_module_logger(__name__).error(
            "Custom certificate CRL publication failed (serial=%s): %s",
            serial,
            type(exc).__name__,
        )
        try:
            await audit_logger.log_security_event(
                event_type="custom_cert_revoke_crl_publish_failed",
                username=actor,
                details={
                    "serial_number": str(serial),
                    "reason": reason,
                    "error": type(exc).__name__,
                    "remediation": "retry POST /admin/api/certificates/crl/regenerate",
                },
                severity="critical",
            )
        except Exception as audit_exc:
            get_module_logger(__name__).error(
                "Custom CRL failure audit failed (serial=%s): %s",
                serial,
                type(audit_exc).__name__,
            )
        raise HTTPInternalError(
            detail=_(
                "Certificate marked revoked but CRL publish failed; retry CRL regeneration."
            )
        ) from exc


async def _cleanup_custom_dns(
    serial: int,
    reason: str,
    actor: str,
    remove_dns: bool,
    *,
    recovered_pq_serial: int | None = None,
    expected_secondary_serial: int | None = None,
) -> bool:
    try:
        manager = get_local_dns_manager()
        lookup_serial = serial
        paired = await manager.get_by_serial(lookup_serial)
        if paired is None and recovered_pq_serial is not None:
            lookup_serial = recovered_pq_serial
            paired = await manager.get_by_serial(lookup_serial)
        if paired is None:
            return False
        result = await get_local_cert_issuer().revoke_and_cleanup(
            serial=lookup_serial,
            also_remove_dns_record=remove_dns,
            reason=reason,
            actor=actor,
            recovered_pq_serial=recovered_pq_serial,
            expected_secondary_serial=expected_secondary_serial,
        )
        if (
            result.get("success") is not True
            or type(result.get("dns_record_removed")) is not bool
        ):
            raise LocalCertIssuerError(
                "Custom certificate DNS cleanup was not confirmed"
            )
        return result["dns_record_removed"] is True
    except Exception as exc:
        get_module_logger(__name__).error(
            "Custom certificate DNS cleanup failed (serial=%s): %s",
            serial,
            type(exc).__name__,
        )
        raise HTTPInternalError(detail=_("Operation failed")) from exc


@certificates_router.delete(
    "/custom/{serial_number}",
    response_model=RevokeCertificateResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Custom cert not found"}},
    status_code=status.HTTP_200_OK,
    summary="Revoke a custom-domain cert and clean up its registry/DNS pairing",
)
async def revoke_custom_certificate(
    serial_number: int = Path(..., ge=1),
    also_remove_dns_record: bool = Query(
        True,
        description=(
            "Default true: drop the paired Unbound A-record (only if the cert "
            "was issued with register_dns=True). Set false to keep the record."
        ),
    ),
    reason: str = Query(
        "superseded",
        pattern=(
            "^(unspecified|key_compromise|ca_compromise|affiliation_changed"
            "|superseded|cessation_of_operation)$"
        ),
    ),
    confirm_ca_compromise: bool = Query(
        False, description="Required true when reason=ca_compromise."
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    _require_ca_compromise_confirmation(
        reason,
        confirm_ca_compromise,
        username=current_user.username,
        serial_number=serial_number,
    )
    await _enforce_local_cert_rate_limit(
        kind="custom_revoke",
        max_per_minute=_CUSTOM_CERT_WRITE_RPM,
        username=current_user.username,
    )

    record = await _load_custom_cert_record(serial_number)
    if record is None:
        raise HTTPNotFoundError(detail=_("Custom certificate not found"))

    ca_serial = await _resolve_custom_revocation_serial(serial_number, record)
    secondary_serial = await _resolve_custom_secondary_serial(record, ca_serial)
    await _revoke_custom_ca(
        ca_serial, reason, current_user.username, secondary_serial=secondary_serial
    )
    dns_record_removed = await _cleanup_custom_dns(
        serial_number,
        reason,
        current_user.username,
        also_remove_dns_record,
        recovered_pq_serial=ca_serial if ca_serial != serial_number else None,
        expected_secondary_serial=secondary_serial,
    )
    try:
        if await db.delete_durable(_custom_cert_key(serial_number)) is not True:
            raise RuntimeError("Custom certificate registry deletion was not confirmed")
    except Exception as exc:
        get_module_logger(__name__).error(
            "Custom certificate registry cleanup failed (serial=%s): %s",
            serial_number,
            type(exc).__name__,
        )
        raise HTTPInternalError(detail=_("Operation failed")) from exc

    get_module_logger(__name__).info(
        f"Custom certificate {serial_number} revoked by {current_user.username} "
        f"- reason: {reason}, dns_record_removed={dns_record_removed}"
    )

    await _audit_committed_custom(
        event_type="custom_cert_revoked",
        username=current_user.username,
        details={
            "serial_number": str(serial_number),
            "ca_serial_number": str(ca_serial),
            "pq_serial_number": (
                str(secondary_serial) if secondary_serial is not None else None
            ),
            "common_name": record.get("common_name"),
            "cert_type": record.get("cert_type"),
            "reason": reason,
            "dns_record_removed": dns_record_removed,
        },
        severity="medium",
    )

    return standard_response(
        data={
            "serial_number": str(serial_number),
            "reason": reason,
            "dns_record_removed": dns_record_removed,
        },
        message=_("Custom certificate %(serial_number)s revoked successfully")
        % {"serial_number": serial_number},
    )


_DEVICE_CERT_WRITE_RPM = 10
_DEVICE_CERT_READ_RPM = 120


def _pki_urls() -> tuple[str, str | None]:
    from ...core.config import get_config

    sec = get_config().security
    base = str(sec.PKI_BASE_URL).rstrip("/")
    ocsp = f"{base}/ocsp" if getattr(sec, "OCSP_ENABLED", True) else None
    return f"{base}/intermediate_ca.crl", ocsp


@certificates_router.post(
    "/device-service/issue",
    response_model=IssueDeviceServiceCertResponse,
    responses=WRITE_RESPONSES
    | {403: {"description": "Device certificates are disabled"}},
    status_code=status.HTTP_201_CREATED,
    summary="Issue a certificate for a LAN device's own service (mutual TLS)",
)
async def issue_device_service_certificate(
    request: DeviceServiceCertRequest,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...certificates.device_service import (
        DeviceServiceCertDisabledError,
        DeviceServiceCertError,
        DeviceServiceCertNotFoundError,
        DeviceServiceCertValidationError,
        get_device_service_cert_issuer,
    )
    from ...core.exceptions import HTTPAuthorizationError

    await _enforce_local_cert_rate_limit(
        kind="device_service_issue",
        max_per_minute=_DEVICE_CERT_WRITE_RPM,
        username=current_user.username,
    )
    try:
        issued = await get_device_service_cert_issuer().issue(
            request, actor=current_user.username
        )
    except DeviceServiceCertDisabledError as e:
        raise HTTPAuthorizationError(
            detail=_("Device certificates are disabled on this router")
        ) from e
    except DeviceServiceCertNotFoundError as e:
        raise HTTPNotFoundError(detail=str(e)) from e
    except DeviceServiceCertValidationError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except DeviceServiceCertError as e:
        get_module_logger(__name__).error("Device certificate issuance failed: %s", e)
        raise HTTPInternalError(detail=_("Failed to issue device certificate")) from e

    response.headers["Cache-Control"] = "no-store"
    crl_url, ocsp_url = _pki_urls()
    return IssueDeviceServiceCertResponse(
        serial_number=str(issued.serial_number),
        common_name=issued.common_name,
        device_mac=issued.device_mac,
        profile=issued.profile,
        san_dns=issued.san_dns,
        san_ips=issued.san_ips,
        expiry_date=_parse_iso_datetime(issued.expiry_date),
        fingerprint_sha256=issued.fingerprint_sha256,
        cert_pem=issued.cert_pem,
        ca_chain_pem=issued.ca_chain_pem,
        key_pem=issued.key_pem,
        p12_b64=issued.p12_b64,
        crl_url=crl_url,
        ocsp_url=ocsp_url,
        download_url=(
            f"/admin/api/certificates/device-service/{issued.serial_number}/download"
        ),
        warnings=issued.warnings,
    )


@certificates_router.get(
    "/device-service",
    response_model=DeviceServiceCertListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List certificates issued for LAN devices' own services",
)
async def list_device_service_certificates(
    device_mac: str | None = Query(
        None, pattern=r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...certificates.device_service import (
        device_service_certs_enabled,
        get_device_service_cert_issuer,
    )

    await _enforce_local_cert_rate_limit(
        kind="device_service_list",
        max_per_minute=_DEVICE_CERT_READ_RPM,
        username=current_user.username,
    )
    rows = await get_device_service_cert_issuer().list_certs(device_mac)
    return DeviceServiceCertListResponse(
        enabled=device_service_certs_enabled(),
        certificates=[DeviceServiceCertListItem(**r) for r in rows],
        count=len(rows),
    )


@certificates_router.get(
    "/device-service/{serial_number}/download",
    responses=ADMIN_RESPONSES
    | {404: {"description": "Certificate not found"}}
    | {
        200: media_response(
            "Device service certificate.", binary=("application/x-pem-file",)
        )
    },
    status_code=status.HTTP_200_OK,
    summary="Download a device-service certificate (public part only)",
    response_class=Response,
)
async def download_device_service_certificate(
    serial_number: int = Path(..., ge=1),
    bundle: str = Query("leaf", pattern="^(leaf|chain|fullchain)$"),
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...certificates.device_service import (
        DeviceServiceCertNotFoundError,
        get_device_service_cert_issuer,
    )

    await _enforce_local_cert_rate_limit(
        kind="device_service_download",
        max_per_minute=_DEVICE_CERT_READ_RPM,
        username=current_user.username,
    )
    try:
        chain_pem = await get_device_service_cert_issuer().get_chain_pem(serial_number)
    except DeviceServiceCertNotFoundError as e:
        raise HTTPNotFoundError(detail=_("Device certificate not found")) from e

    pem = _build_pem_bundle(chain_pem, bundle, get_internal_ca_manager().root_ca_cert)
    suffix = "pem" if bundle == "leaf" else f"{bundle}.pem"
    return Response(
        content=pem,
        media_type="application/x-pem-file",
        headers={
            "Content-Disposition": (
                f'attachment; filename="device-{serial_number}.{suffix}"'
            )
        },
    )


@certificates_router.delete(
    "/device-service/{serial_number}",
    response_model=RevokeCertificateResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Revoke a device-service certificate and republish the CRL",
)
async def revoke_device_service_certificate(
    serial_number: int = Path(..., ge=1),
    reason: str = Query(
        "cessation_of_operation",
        pattern=(
            "^(unspecified|key_compromise|affiliation_changed|superseded|cessation_of_operation)$"
        ),
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...certificates.device_service import (
        DeviceServiceCertError,
        DeviceServiceCertNotFoundError,
        DeviceServiceCRLPublishError,
        get_device_service_cert_issuer,
    )

    await _enforce_local_cert_rate_limit(
        kind="device_service_revoke",
        max_per_minute=_DEVICE_CERT_WRITE_RPM,
        username=current_user.username,
    )
    try:
        data = await get_device_service_cert_issuer().revoke(
            serial_number, reason=reason, actor=current_user.username
        )
    except DeviceServiceCertNotFoundError as e:
        raise HTTPNotFoundError(detail=_("Device certificate not found")) from e
    except DeviceServiceCRLPublishError as e:
        raise HTTPInternalError(
            detail=_(
                "Certificate marked revoked but CRL publish failed; retry CRL regeneration."
            )
        ) from e
    except DeviceServiceCertError as e:
        raise HTTPValidationError(detail=_("Operation failed")) from e

    return standard_response(
        data=data,
        message=_("Device certificate %(serial_number)s revoked")
        % {"serial_number": serial_number},
    )
