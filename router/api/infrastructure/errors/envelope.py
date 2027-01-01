from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ErrorDetail(BaseModel):

    message: str = Field(
        description="Human-readable, already-translated error message.",
    )
    error_reference: str = Field(
        description=(
            "Unique troubleshooting reference in the form "
            "``{PREFIX}-{ID}`` (e.g. ``AUTH-001-ABCD1234``). Clients should "
            "surface this to end users so support can look up server-side "
            "logs by error_id."
        ),
        examples=["AUTH-001-ABCD1234", "GAD-404-7F3E1C22"],
    )
    error_code: str | None = Field(
        default=None,
        description=(
            "Optional machine-readable code from "
            "``api.core.responses.ErrorCodes`` for client-side branching "
            "(e.g. ``AUTH_TOKEN_EXPIRED``). Omitted for generic HTTP errors."
        ),
    )
    details: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Additional context (field-level validation errors, retry hints, "
            "etc.). Only populated in non-production environments to avoid "
            "leaking internals."
        ),
    )

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "message": "Authentication failed",
                "error_reference": "AUTH-001-ABCD1234",
                "error_code": "AUTH_TOKEN_EXPIRED",
                "details": {},
            }
        }
    )


class ErrorEnvelope(BaseModel):

    detail: ErrorDetail

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "detail": {
                    "message": "Authentication failed",
                    "error_reference": "AUTH-001-ABCD1234",
                }
            }
        }
    )


class PublicNotFoundEnvelope(BaseModel):

    error: str
    message: str


NotFoundEnvelope = ErrorEnvelope | PublicNotFoundEnvelope


class ValidationEnvelope(BaseModel):

    detail: ErrorDetail | list[dict[str, Any]]


class SetupPinUnavailableEnvelope(BaseModel):

    expires_at: None
    remaining_seconds: int
    message: str


class SetupExpiredEnvelope(BaseModel):

    completed: bool
    is_expired: bool
    message: str


class FinalizeSetupResponse(BaseModel):

    success: bool = Field(description="True if the restart spawn succeeded.")
    restart_initiated: bool = Field(
        description=(
            "True if a restart subprocess was spawned (or already in flight "
            "via the idempotency dedupe key)."
        ),
    )
    current_pid: int = Field(
        description="PID of the API process handling this request.",
    )
    restart_process_pid: int | None = Field(
        default=None,
        description=(
            "PID of the spawned ``gadnet-restart.sh`` process. None on the "
            "duplicate-call path (the original PID is already running)."
        ),
    )
    message: str = Field(description="Human-readable status message.")
    errors: list[str] | None = Field(
        default=None,
        description="Spawn errors when ``success=False`` (non-empty on 500).",
    )
    correlation_id: str | None = Field(
        default=None,
        description=(
            "Stable correlation_id tying this response to audit events and "
            "/var/log/gadnet/restart.log lines. Survives the duplicate-call "
            "boundary so consumers can join across the dedupe."
        ),
    )


class RetryZonesResponse(BaseModel):

    success: bool = Field(description="True if the retry spawn was accepted.")
    retry_initiated: bool = Field(
        description=(
            "True if the retry coroutine was spawned (or already in flight via "
            "the idempotency lock)."
        ),
    )
    message: str = Field(description="Human-readable status message.")
    correlation_id: str | None = Field(
        default=None,
        description=(
            "Stable correlation_id tying this retry to audit events. The next "
            "``/setup-ready`` 503 (if it fails again) will surface the new id."
        ),
    )


class SetupReadyResponse(BaseModel):

    ready: bool = Field(
        description=(
            "True only when zones, DNS, certificates and health all "
            "pass. Frontend gates the admin.gadnet redirect on this."
        ),
    )
    zones_ready: bool = Field(
        default=False,
        description="True when ``setup:zones_ready`` is present in Redis.",
    )
    dns_ready: bool | None = Field(
        default=None,
        description="True when ``admin.{hostname}`` resolves locally.",
    )
    certs_ready: bool | None = Field(
        default=None,
        description="True when mTLS cert + key files exist on disk.",
    )
    health_status: str | None = Field(
        default=None,
        description=(
            "Health classification from ``_get_health_status_level``: "
            "``healthy`` / ``degraded`` / ``unhealthy`` / ``unknown``."
        ),
    )
    admin_domain: str | None = Field(
        default=None,
        description="Hostname clients should redirect to (e.g. ``admin.gadnet``).",
    )
    message: str = Field(description="Human-readable status message.")
    blocker: str | None = Field(
        default=None,
        description=(
            "When ``ready=false``, names the current blocking subsystem. "
            "Values: ``zones_pending`` (zone creation still in flight), "
            "``zones_not_started`` (no lock, no result — wizard should "
            "re-trigger finalize-setup), ``zones_failed`` (creation "
            "errored — frontend offers Retry via POST /retry-zones), "
            "``dns_pending``, ``certs_pending``, ``health_pending``. "
            "Null when ``ready=true``."
        ),
    )
    error: str | None = Field(
        default=None,
        description="When ``blocker=zones_failed``, the first 300 chars of the error.",
    )
    correlation_id: str | None = Field(
        default=None,
        description=(
            "Correlation id of the failing zone-creation attempt, propagated "
            "from ``audit_logger``. Lets the user hand support one string "
            "that joins the entire audit trail."
        ),
    )
    retry_after_seconds: int | None = Field(
        default=None,
        description=(
            "Hint to the polling loop: 0 for terminal failure (retry by "
            "explicit user action only), >0 for in-flight states."
        ),
    )


class MTLSConfigResponse(BaseModel):

    configured: bool = Field(
        description="True if mTLS is enabled in the running config.",
    )
    ca_present: bool = Field(
        description="True if the CA certificate file is on disk.",
    )
    fingerprint: str | None = Field(
        default=None,
        description="SHA-256 fingerprint of the CA cert (hex, lowercase).",
    )


class GenerateCertificateResponse(BaseModel):

    success: bool = Field(description="True on successful CSR signing.")
    certificate_pem: str = Field(
        description="X.509 client certificate, PEM-encoded.",
    )
    issuer_pem: str | None = Field(
        default=None,
        description="Intermediate / issuing CA cert (PEM) when chain expansion needed.",
    )
    serial: str | None = Field(
        default=None,
        description="Hex serial of the issued certificate.",
    )
    not_after: datetime | None = Field(
        default=None,
        description="ISO-8601 expiry timestamp.",
    )


class SetupHealthResponse(BaseModel):

    status: Literal["ready", "busy", "degraded", "unknown"] = Field(
        description="Aggregate setup readiness classification.",
    )
    admin_configured: bool = Field(
        description="True if admin user already registered (post-setup).",
    )
    services: dict[str, bool] = Field(
        default_factory=dict,
        description="Per-service readiness flags (dnsmasq, redis, certs, ...).",
    )
    timestamp: datetime = Field(
        description="ISO-8601 UTC timestamp of this probe.",
    )


class RestartStatusResponse(BaseModel):

    success: bool = Field(
        description="True if the status probe ran without internal errors.",
    )
    redirect_ready: bool = Field(
        description=(
            "True once admin.gadnet is usable: DNS + Redis + certs ready and "
            "health is not 'unhealthy'. Tolerates 'degraded' — this, not "
            "'success', is the client's redirect gate."
        ),
    )
    internet_ready: bool = Field(
        default=False,
        description=(
            "True when LAN->WAN egress is actually restored: a default route "
            "exists AND a NAT MASQUERADE rule is installed. This is what a "
            "wedged bridge-interfaces / failed zone-firewall restore leaves "
            "missing (incident 2026-07-04), so the restart UI can wait for real "
            "internet instead of just 'the web process answered'. Independent of "
            "redirect_ready — admin login stays allowed without internet so the "
            "operator can fix it."
        ),
    )
    service_running: bool = Field(
        description="API uvicorn is responding on :8443.",
    )
    restart_completed: bool = Field(
        description="``/var/log/gadnet/restart.log`` contains the success line.",
    )
    dns_ready: bool = Field(
        description="``admin.gadnet`` resolves via local dnsmasq.",
    )
    redis_ready: bool = Field(
        description="``redis-cli ping`` returns PONG.",
    )
    certs_ready: bool = Field(
        description="mTLS cert + key present on disk.",
    )
    health_status: Literal["healthy", "degraded", "unhealthy", "unknown"] = Field(
        description="Aggregate health classification from the readiness probe.",
    )
    services_ready: bool = Field(
        description="All four readiness signals (dns/redis/certs/health) are true.",
    )
    services_ready_in_log: bool = Field(
        description="restart.log records services_ready=1 from gadnet-restart.sh.",
    )
    admin_domain: str = Field(
        description="Hostname the client should redirect to (``admin.gadnet``).",
    )
    router_ip: str = Field(
        description="Router IP for fallback redirect when DNS not yet ready.",
    )
    message: str = Field(description="Human-readable status message.")
    timestamp: datetime = Field(
        description="ISO-8601 UTC timestamp of this probe.",
    )
    startup_pid: int = Field(
        default=0,
        description=(
            "PID of the process answering this probe (same value as /health). A "
            "client that recorded the pre-restart PID proves the new instance is "
            "serving when this differs — the single :8443 listener serves both the "
            "setup and admin vhosts, so there is no second socket that could lag."
        ),
    )
    restart_in_progress: bool = Field(
        default=False,
        description=(
            "Live read of the restart cycle: the ``restart:in_progress`` lock "
            "finalize-setup takes OR the ``restart:heartbeat`` gadnet-restart.sh "
            "refreshes every 5 s. The script's EXIT trap clears both only after "
            "PHASE 7, so 'both absent' is the application-visible proof that the "
            "restart finished — not merely that some process answered. Fails safe "
            "to True when Redis cannot be read."
        ),
    )
    handover_ready: bool = Field(
        default=False,
        description=(
            "``redirect_ready and not restart_in_progress`` — the single field a "
            "client should gate a redirect to admin.gadnet on. redirect_ready alone "
            "is satisfiable by the OLD, still-draining process during the stop "
            "window, which is what produced ERR_CONNECTION_REFUSED right after "
            "finalize-setup."
        ),
    )
