#!/usr/bin/env python3

from __future__ import annotations

import shlex
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict, Field

from api.i18n import _

from ...auth import User, require_roles
from ...auth.dependencies import require_est_admin_proof
from ...certificates.algorithms import pq_supported, pq_supported_reason
from ...certificates.est_enrollment import (
    ESTError,
    ESTForbiddenError,
    ESTNotFoundError,
    ESTProfile,
    ESTSignatureAlg,
    ESTUnavailableError,
    ESTValidationError,
    create_enrollment_token,
    list_active_tokens,
    list_est_certificates,
    revoke_enrollment_token,
    revoke_est_certificate,
)
from ...certificates.ssl_manager import (
    STRICT_PQC_ONLY_GROUPS,
    STRICT_TLS_GROUPS,
    probe_pqc_kem_available,
)
from ...core.config import (
    ESTConfig,
    _resolve_pki_fqdn,
    get_config,
    resolve_effective_est_config,
    save_est_override,
)
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...est.listener import get_est_runtime_state, reload_est_listener
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting import (
    RateLimitStatus,
    redis_rate_limiter,
)

_logger = get_module_logger(__name__)

est_admin_router = APIRouter(prefix="/est", tags=["EST"])


class ESTConfigPayload(BaseModel):

    enabled: bool
    port: int
    pqc_transport_mode: Literal["hybrid", "strict"]
    pq_issuance_enabled: bool
    allowed_zones: list[str]
    reenroll_enabled: bool
    cert_validity_days: int
    token_ttl_seconds: int
    bind_source_mac: bool
    source: Literal["override", "system.conf", "default"]


class ESTConfigUpdateRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    pqc_transport_mode: Literal["hybrid", "strict"]
    pq_issuance_enabled: bool
    allowed_zones: list[str] = Field(default_factory=list)
    reenroll_enabled: bool
    cert_validity_days: int = Field(ge=1, le=100)
    token_ttl_seconds: int = Field(ge=60, le=86400)
    bind_source_mac: bool


class ESTRuntimeState(BaseModel):

    running: bool
    port: int
    pqc_transport_mode: Literal["hybrid", "strict"]
    advertised_groups: list[str]
    last_error: str | None = None


class ESTZoneOption(BaseModel):

    zone_id: str
    zone_name: str
    zone_type: str


class ESTPQCPosture(BaseModel):

    kem_available: bool
    strict_groups: list[str]
    hybrid_groups: list[str]
    pq_ca_available: bool
    pq_ca_reason: str | None = None
    est_enrollments_total: int
    est_enrollments_hybrid_pqc: int
    est_pq_certs_count: int


class ESTStatusResponse(BaseModel):

    est_base_url: str
    est_pq_base_url: str
    pki_hostname: str
    runtime: ESTRuntimeState
    config: ESTConfigPayload
    pqc: ESTPQCPosture
    available_zones: list[ESTZoneOption]
    active_token_count: int
    certificate_count: int


class ESTTokenCreateRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    common_name: str = Field(..., min_length=1, max_length=64)
    device_mac: str | None = None
    device_name: str = Field(default="", max_length=128)
    profile: ESTProfile = "client"
    signature_algorithm: ESTSignatureAlg = "classical"
    san_domains: list[str] = Field(default_factory=list, max_length=16)
    san_ips: list[str] = Field(default_factory=list, max_length=8)
    validity_days: int | None = Field(default=None, ge=1, le=100)
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)
    bind_source_mac: bool | None = None


class ESTTokenItem(BaseModel):

    token_id: str
    device_mac: str | None = None
    device_name: str = ""
    common_name: str
    profile: ESTProfile
    signature_algorithm: ESTSignatureAlg
    san_domains: list[str]
    san_ips: list[str]
    validity_days: int
    bind_source_mac: bool
    created_by: str
    created_at: str
    expires_at: str


class ESTTokenCreateResponse(BaseModel):

    token: ESTTokenItem
    username: str
    secret: str
    est_base_url: str
    enroll_url: str
    cacerts_url: str
    openssl_csr_cmd: str
    curl_enroll_cmd: str


class ESTTokenListResponse(BaseModel):

    tokens: list[ESTTokenItem]
    count: int


class ESTCertItem(BaseModel):

    serial_number: str
    common_name: str
    device_mac: str | None = None
    device_name: str = ""
    profile: ESTProfile
    signature_algorithm: ESTSignatureAlg
    san_domains: list[str]
    san_ips: list[str]
    issued_at: str
    expires_at: str
    status: Literal["active", "revoked", "expired"]
    renewed_from: str | None = None
    negotiated_tls_group: str | None = None
    tls_version: str | None = None
    hybrid_pqc: bool = False
    revoked_at: str | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None


class ESTCertListResponse(BaseModel):

    certificates: list[ESTCertItem]
    count: int


class ESTActionResponse(BaseModel):

    success: bool = True
    message: str


def _est_urls(port: int) -> tuple[str, str, str]:
    host = _resolve_pki_fqdn()
    base = f"https://{host}:{port}/.well-known/est"
    return host, base, f"{base}/pq"


def _available_lan_zones() -> list[ESTZoneOption]:
    try:
        from ...network.zones import zone_manager

        zones_map = getattr(zone_manager, "zones", {}) or {}
        out: list[ESTZoneOption] = []
        for zid, z in zones_map.items():
            zid_str = str(zid).strip().lower()
            if zid_str == "wan":
                continue
            z_type = getattr(getattr(z, "zone_type", None), "value", "custom")
            z_name = str(getattr(z, "zone_name", zid_str))
            out.append(
                ESTZoneOption(zone_id=zid_str, zone_name=z_name, zone_type=str(z_type))
            )
        if out:
            return out
    except Exception:
        pass
    return [
        ESTZoneOption(zone_id="admin", zone_name="Admin", zone_type="admin"),
        ESTZoneOption(zone_id="trusted", zone_name="Trusted", zone_type="trusted"),
        ESTZoneOption(zone_id="iot", zone_name="IoT", zone_type="iot"),
        ESTZoneOption(zone_id="guest", zone_name="Guest", zone_type="guest"),
    ]


def _config_payload(
    cfg: ESTConfig, source: Literal["override", "system.conf", "default"]
) -> ESTConfigPayload:
    return ESTConfigPayload(
        enabled=bool(cfg.EST_ENABLED),
        port=int(cfg.EST_PORT),
        pqc_transport_mode=cfg.EST_PQC_TRANSPORT_MODE,
        pq_issuance_enabled=bool(cfg.EST_PQ_ISSUANCE_ENABLED),
        allowed_zones=list(cfg.EST_ALLOWED_ZONES),
        reenroll_enabled=bool(cfg.EST_REENROLL_ENABLED),
        cert_validity_days=int(cfg.EST_CERT_VALIDITY_DAYS),
        token_ttl_seconds=int(cfg.EST_TOKEN_TTL_SECONDS),
        bind_source_mac=bool(cfg.EST_BIND_SOURCE_MAC),
        source=source,
    )


def _cert_status(
    raw_revoked: bool, expires_at: str
) -> Literal["active", "revoked", "expired"]:
    if raw_revoked:
        return "revoked"
    try:
        if datetime.fromisoformat(expires_at) <= datetime.now(UTC):
            return "expired"
    except ValueError:
        pass
    return "active"


def _map_domain_error(exc: ESTError) -> Exception:
    if isinstance(exc, ESTValidationError):
        return HTTPValidationError(detail=str(exc))
    if isinstance(exc, ESTForbiddenError):
        return HTTPAuthorizationError(detail=str(exc))
    if isinstance(exc, ESTNotFoundError):
        return HTTPNotFoundError(detail=str(exc))
    if isinstance(exc, ESTUnavailableError):
        return HTTPServiceUnavailableError(detail=str(exc))
    return HTTPInternalError(detail=str(exc))


@est_admin_router.get(
    "/status",
    response_model=ESTStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get EST server configuration, live PQC runtime posture, and counters",
)
async def get_est_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> ESTStatusResponse:
    cfg, source = resolve_effective_est_config()
    runtime_dict = get_est_runtime_state()
    pki_host, base_url, pq_base_url = _est_urls(int(runtime_dict["port"]))
    tokens = await list_active_tokens()
    certs = await list_est_certificates()

    return ESTStatusResponse(
        est_base_url=base_url,
        est_pq_base_url=pq_base_url,
        pki_hostname=pki_host,
        runtime=ESTRuntimeState(
            running=bool(runtime_dict["running"]),
            port=int(runtime_dict["port"]),
            pqc_transport_mode=runtime_dict["pqc_transport_mode"],
            advertised_groups=list(runtime_dict["advertised_groups"]),
            last_error=runtime_dict.get("last_error"),
        ),
        config=_config_payload(cfg, source),
        pqc=ESTPQCPosture(
            kem_available=probe_pqc_kem_available(),
            strict_groups=STRICT_PQC_ONLY_GROUPS.split(":"),
            hybrid_groups=STRICT_TLS_GROUPS.split(":"),
            pq_ca_available=pq_supported(),
            pq_ca_reason=pq_supported_reason(),
            est_enrollments_total=len(certs),
            est_enrollments_hybrid_pqc=sum(1 for c in certs if c.hybrid_pqc),
            est_pq_certs_count=sum(1 for c in certs if c.signature_algorithm == "pq"),
        ),
        available_zones=_available_lan_zones(),
        active_token_count=len(tokens),
        certificate_count=len(certs),
    )


@est_admin_router.put(
    "/config",
    response_model=ESTConfigPayload,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update EST server settings, PQC mode, and zone firewall access",
)
async def update_est_config(
    body: ESTConfigUpdateRequest,
    current_user: User = Depends(require_est_admin_proof),
) -> ESTConfigPayload:
    rate, _rl_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:est_config:{current_user.username}",
        max_requests=10,
        window_seconds=60,
    )
    if rate != RateLimitStatus.ALLOWED:
        raise HTTPRateLimitError(detail=_("Too many EST configuration changes"))

    if body.pqc_transport_mode == "strict" and not probe_pqc_kem_available():
        raise HTTPValidationError(
            detail=_(
                "Strict post-quantum TLS mode requires OpenSSL >= 3.5 with ML-KEM support"
            )
        )
    if body.pq_issuance_enabled and not pq_supported():
        reason = pq_supported_reason() or "unavailable"
        raise HTTPValidationError(
            detail=_(
                "Cannot enable PQ CA issuance: ML-DSA-65 chain unavailable (%(reason)s)"
            )
            % {"reason": reason}
        )

    clean_zones = [
        z.strip().lower()
        for z in body.allowed_zones
        if z.strip() and z.strip().lower() != "wan"
    ]
    clean_zones = list(dict.fromkeys(clean_zones))
    if body.enabled and not clean_zones:
        raise HTTPValidationError(
            detail=_("Select at least one LAN zone allowed to reach the EST server")
        )

    override_payload = {
        "enabled": bool(body.enabled),
        "pqc_transport_mode": body.pqc_transport_mode,
        "pq_issuance_enabled": bool(body.pq_issuance_enabled),
        "allowed_zones": clean_zones,
        "reenroll_enabled": bool(body.reenroll_enabled),
        "cert_validity_days": int(body.cert_validity_days),
        "token_ttl_seconds": int(body.token_ttl_seconds),
        "bind_source_mac": bool(body.bind_source_mac),
    }
    try:
        save_est_override(override_payload)
    except OSError as exc:
        _logger.error("Failed to save EST config override: %s", exc)
        raise HTTPInternalError(
            detail=_("Failed to persist EST configuration")
        ) from exc

    cfg, source = resolve_effective_est_config()
    get_config().est = cfg
    await reload_est_listener()

    await audit_logger.log_security_event(
        event_type="est_config_updated",
        username=current_user.username,
        details=override_payload,
        severity="high",
    )
    return _config_payload(cfg, source)


@est_admin_router.get(
    "/tokens",
    response_model=ESTTokenListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List active one-time EST enrollment tokens",
)
async def get_est_tokens(
    current_user: User = Depends(require_roles(["admin"])),
) -> ESTTokenListResponse:
    records = await list_active_tokens()
    items = [
        ESTTokenItem(
            token_id=r.token_id,
            device_mac=r.device_mac,
            device_name=r.device_name,
            common_name=r.common_name,
            profile=r.profile,
            signature_algorithm=r.signature_algorithm,
            san_domains=r.san_domains,
            san_ips=r.san_ips,
            validity_days=r.validity_days,
            bind_source_mac=r.bind_source_mac,
            created_by=r.created_by,
            created_at=r.created_at,
            expires_at=r.expires_at,
        )
        for r in records
    ]
    return ESTTokenListResponse(tokens=items, count=len(items))


def _client_commands(
    *,
    common_name: str,
    username: str,
    secret: str,
    enroll_url: str,
    signature_algorithm: ESTSignatureAlg,
) -> tuple[str, str]:
    quoted_subj = shlex.quote(f"/CN={common_name}")
    quoted_cred = shlex.quote(f"{username}:{secret}")
    quoted_url = shlex.quote(enroll_url)
    if signature_algorithm == "pq":
        csr_cmd = (
            f"openssl genpkey -algorithm ML-DSA-65 -out est.key && "
            f"openssl req -new -key est.key -subj {quoted_subj} "
            f"-outform DER | base64 > est.csr.b64"
        )
    else:
        csr_cmd = (
            f"openssl ecparam -name prime256v1 -genkey -noout -out est.key && "
            f"openssl req -new -sha256 -key est.key -subj {quoted_subj} "
            f"-outform DER | base64 > est.csr.b64"
        )
    curl_cmd = (
        f"curl --fail-with-body --cacert gadnet-root-ca.pem "
        f"--tlsv1.3 --curves X25519MLKEM768 "
        f"-u {quoted_cred} -H 'Content-Type: application/pkcs10' "
        f"--data-binary @est.csr.b64 {quoted_url} -o est-cert.p7b"
    )
    return csr_cmd, curl_cmd


@est_admin_router.post(
    "/tokens",
    response_model=ESTTokenCreateResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a single-use EST enrollment token",
)
async def post_est_token(
    body: ESTTokenCreateRequest,
    current_user: User = Depends(require_est_admin_proof),
) -> ESTTokenCreateResponse:
    rate, _rl_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:est_token_create:{current_user.username}",
        max_requests=20,
        window_seconds=60,
    )
    if rate != RateLimitStatus.ALLOWED:
        raise HTTPRateLimitError(detail=_("Too many EST tokens created"))

    try:
        rec, secret = await create_enrollment_token(
            common_name=body.common_name,
            created_by=current_user.username,
            device_mac=body.device_mac,
            device_name=body.device_name,
            profile=body.profile,
            signature_algorithm=body.signature_algorithm,
            san_domains=body.san_domains,
            san_ips=body.san_ips,
            validity_days=body.validity_days,
            ttl_seconds=body.ttl_seconds,
            bind_source_mac=body.bind_source_mac,
        )
    except ESTError as exc:
        raise _map_domain_error(exc) from exc

    cfg, _src = resolve_effective_est_config()
    _pki_host, base_url, pq_base_url = _est_urls(int(cfg.EST_PORT))
    label = (
        "pq"
        if rec.signature_algorithm == "pq"
        else ("mtls" if rec.profile == "server_client" else rec.profile)
    )
    scoped_base = pq_base_url if label == "pq" else f"{base_url}/{label}"
    enroll_url = f"{scoped_base}/simpleenroll"
    cacerts_url = f"{scoped_base}/cacerts"
    csr_cmd, curl_cmd = _client_commands(
        common_name=rec.common_name,
        username=rec.token_id,
        secret=secret,
        enroll_url=enroll_url,
        signature_algorithm=rec.signature_algorithm,
    )

    return ESTTokenCreateResponse(
        token=ESTTokenItem(
            token_id=rec.token_id,
            device_mac=rec.device_mac,
            device_name=rec.device_name,
            common_name=rec.common_name,
            profile=rec.profile,
            signature_algorithm=rec.signature_algorithm,
            san_domains=rec.san_domains,
            san_ips=rec.san_ips,
            validity_days=rec.validity_days,
            bind_source_mac=rec.bind_source_mac,
            created_by=rec.created_by,
            created_at=rec.created_at,
            expires_at=rec.expires_at,
        ),
        username=rec.token_id,
        secret=secret,
        est_base_url=scoped_base,
        enroll_url=enroll_url,
        cacerts_url=cacerts_url,
        openssl_csr_cmd=csr_cmd,
        curl_enroll_cmd=curl_cmd,
    )


@est_admin_router.delete(
    "/tokens/{token_id}",
    response_model=ESTActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Revoke an unused EST enrollment token",
)
async def delete_est_token(
    token_id: str,
    current_user: User = Depends(require_est_admin_proof),
) -> ESTActionResponse:
    try:
        await revoke_enrollment_token(token_id, actor=current_user.username)
    except ESTError as exc:
        raise _map_domain_error(exc) from exc
    return ESTActionResponse(message=_("EST enrollment token revoked"))


@est_admin_router.get(
    "/certificates",
    response_model=ESTCertListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List certificates issued through EST",
)
async def get_est_certificates(
    current_user: User = Depends(require_roles(["admin"])),
) -> ESTCertListResponse:
    records = await list_est_certificates()
    items = [
        ESTCertItem(
            serial_number=r.serial_number,
            common_name=r.common_name,
            device_mac=r.device_mac,
            device_name=r.device_name,
            profile=r.profile,
            signature_algorithm=r.signature_algorithm,
            san_domains=r.san_domains,
            san_ips=r.san_ips,
            issued_at=r.issued_at,
            expires_at=r.expires_at,
            status=_cert_status(r.revoked, r.expires_at),
            renewed_from=r.renewed_from,
            negotiated_tls_group=r.negotiated_tls_group,
            tls_version=r.tls_version,
            hybrid_pqc=r.hybrid_pqc,
            revoked_at=r.revoked_at,
            revoked_by=r.revoked_by,
            revocation_reason=r.revocation_reason,
        )
        for r in records
    ]
    return ESTCertListResponse(certificates=items, count=len(items))


@est_admin_router.delete(
    "/certificates/{serial}",
    response_model=ESTActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Revoke an EST-issued certificate and republish CRL",
)
async def delete_est_certificate(
    serial: str,
    reason: str = "cessation_of_operation",
    current_user: User = Depends(require_roles(["admin"])),
) -> ESTActionResponse:
    if not serial.isdigit():
        raise HTTPValidationError(detail=_("Invalid certificate serial number"))
    try:
        await revoke_est_certificate(serial, reason=reason, actor=current_user.username)
    except ESTError as exc:
        raise _map_domain_error(exc) from exc
    return ESTActionResponse(message=_("EST certificate revoked"))
