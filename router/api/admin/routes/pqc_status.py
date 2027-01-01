#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import json
import os
import ssl
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...core.database import db
from ...core.exceptions import (
    HTTPInternalError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ..models.responses import (
    PQListenerStatusResponse,
    TogglePQListenerResponse,
)
from ._common import crud_endpoint, standard_response

_logger = get_module_logger(__name__)

_MAX_HANDSHAKES_SCANNED = 5000

_AGGREGATION_WINDOW_HOURS = 24


class _OpenSSLState(BaseModel):
    version: str
    pqc_available: bool
    cli_mldsa_available: bool
    cli_mlkem_available: bool


class _TLSGroupsState(BaseModel):
    advertised: list[str]
    hybrid_pqc_members: list[str]
    p384_hybrid_active: bool


class _PQListenerState(BaseModel):
    enabled: bool
    leaf_cert_present: bool
    hostname: str
    misconfigured: bool = Field(
        default=False,
        description=(
            "True when PQ_LISTENER_ENABLED=true but the ML-DSA-65 leaf cert "
            "is absent on disk. In that state admin-pq.gadnet silently falls "
            "through to the classical SSLContext, so browsers reaching the "
            "PQ hostname see a hostname-mismatch error on the classical leaf. "
            "Also True when the leaf is on disk but this process could not "
            "load it into the PQ SSLContext."
        ),
    )
    misconfig_reason: str | None = Field(
        default=None,
        description=(
            "Why the listener is misconfigured: the PQ SSLContext build error "
            "of this process, or a missing-leaf note. None when healthy."
        ),
    )


class _CAHealthState(BaseModel):

    ca_init_ok: bool
    last_ca_init_failure_ts: str | None
    last_leaf_init_failure_ts: str | None
    last_ok_ts: str | None


class _HandshakesWindow(BaseModel):
    total: int
    window_hours: int
    by_group: dict[str, int]
    hybrid_pqc_count: int
    hybrid_pqc_ratio: float
    pq_leaf_served_count: int
    newest_handshake_ts: str | None
    oldest_handshake_ts: str | None
    truncated: bool = Field(
        default=False,
        description=(
            "True when more than _MAX_HANDSHAKES_SCANNED events landed in "
            "the window — counts represent a sample, not the full traffic."
        ),
    )


class PQCStatusResponse(BaseModel):
    openssl: _OpenSSLState
    tls_groups: _TLSGroupsState
    pq_listener: _PQListenerState
    handshakes_24h: _HandshakesWindow | None
    health: _CAHealthState
    verdict: Literal[
        "ACTIVE",
        "AWAITING_CLIENTS",
        "DEGRADED",
        "INACTIVE",
        "PRISTINE",
        "FAILED",
    ]


pqc_status_router = APIRouter(
    tags=["PQC Status"],
    dependencies=[Depends(require_admin)],
)


_OPENSSL_PQC_FLOOR = (3, 5, 0)


def _linked_openssl_meets_pqc_floor() -> bool:
    try:
        return tuple(ssl.OPENSSL_VERSION_INFO[:3]) >= _OPENSSL_PQC_FLOOR
    except Exception:
        return False


def _collect_openssl_state() -> _OpenSSLState:
    from ...certificates.openssl_cli import (
        is_openssl_cli_mlkem_available,
        is_openssl_cli_pqc_available,
    )

    return _OpenSSLState(
        version=ssl.OPENSSL_VERSION,
        pqc_available=_linked_openssl_meets_pqc_floor(),
        cli_mldsa_available=is_openssl_cli_pqc_available(),
        cli_mlkem_available=is_openssl_cli_mlkem_available(),
    )


def _collect_tls_groups_state() -> _TLSGroupsState:
    from ...certificates.ssl_manager import (
        HAS_SECP384R1_MLKEM1024,
        HYBRID_PQC_GROUPS,
        STRICT_TLS_GROUPS,
    )

    advertised = STRICT_TLS_GROUPS.split(":")
    hybrid_members = [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
    ]
    assert all(
        m in HYBRID_PQC_GROUPS for m in hybrid_members
    ), "HYBRID_PQC_GROUPS drifted from the IANA-registered hybrid trio"
    return _TLSGroupsState(
        advertised=advertised,
        hybrid_pqc_members=hybrid_members,
        p384_hybrid_active=HAS_SECP384R1_MLKEM1024,
    )


def _collect_pq_listener_state() -> _PQListenerState:
    from ...core.config import _get_system_value, _resolve_pq_listener_enabled

    enabled = _resolve_pq_listener_enabled()
    hostname = str(_get_system_value("CA_PQ_SERVER_HOSTNAME", "admin-pq.gadnet"))
    leaf_path = str(
        _get_system_value(
            "CA_PQ_SERVER_CERT_PATH",
            "/etc/gadnet/ca/pq/server_leaf_pq.crt",
        )
    )
    try:
        from ...certificates.internal_ca import get_internal_ca_manager

        manager_leaf = getattr(get_internal_ca_manager(), "pq_server_cert", None)
        if manager_leaf is not None:
            leaf_path = str(manager_leaf)
    except Exception:  # pragma: no cover
        pass
    leaf_present = Path(leaf_path).exists()
    reason: str | None = None
    if enabled and not leaf_present:
        reason = f"ML-DSA-65 leaf certificate not found at {leaf_path}"
    elif enabled:
        from ...certificates.ssl_manager import get_pq_ssl_build_error

        reason = get_pq_ssl_build_error()
    return _PQListenerState(
        enabled=enabled,
        leaf_cert_present=leaf_present,
        hostname=hostname,
        misconfigured=reason is not None,
        misconfig_reason=reason,
    )


def _resolve_listener_status_with_source() -> dict[str, Any]:
    from ...core.config import _get_pq_listener_override_path, _get_system_value

    override_path = _get_pq_listener_override_path()
    source: Literal["override", "system.conf", "default"]
    if os.path.exists(override_path):
        try:
            with open(override_path, encoding="utf-8") as fh:
                raw = fh.read().strip().lower()
            enabled = raw in ("1", "true", "yes", "on")
            source = "override"
        except OSError:
            enabled = (
                str(_get_system_value("PQ_LISTENER_ENABLED", "false")).strip().lower()
                == "true"
            )
            source = "system.conf"
    else:
        sysconf_raw = _get_system_value("PQ_LISTENER_ENABLED", None)
        if sysconf_raw is None:
            enabled = False
            source = "default"
        else:
            enabled = str(sysconf_raw).strip().lower() == "true"
            source = "system.conf"

    hostname = str(_get_system_value("CA_PQ_SERVER_HOSTNAME", "admin-pq.gadnet"))
    leaf_path = str(
        _get_system_value(
            "CA_PQ_SERVER_CERT_PATH",
            "/etc/gadnet/ca/pq/server_leaf_pq.crt",
        )
    )
    return {
        "enabled": enabled,
        "leaf_cert_present": Path(leaf_path).exists(),
        "hostname": hostname,
        "source": source,
    }


def _bucket_handshake_events(
    events: list[Any],
) -> tuple[dict[str, int], int, int, str | None, str | None]:
    by_group: dict[str, int] = {}
    hybrid_count = 0
    pq_leaf_count = 0
    newest_ts: float | None = None
    oldest_ts: float | None = None
    for evt in events:
        if not isinstance(evt, dict):
            continue
        if evt.get("event_type") != "tls_handshake":
            continue
        details = evt.get("details") or {}
        group_val = details.get("group") if isinstance(details, dict) else None
        grp = group_val if isinstance(group_val, str) else "unknown"
        by_group[grp] = by_group.get(grp, 0) + 1
        if isinstance(details, dict):
            if details.get("hybrid_pqc"):
                hybrid_count += 1
            if details.get("pq_leaf_served"):
                pq_leaf_count += 1
        ts_raw = evt.get("timestamp")
        ts_val: float | None = None
        if isinstance(ts_raw, int | float):
            ts_val = float(ts_raw)
        elif isinstance(ts_raw, str):
            try:
                ts_val = datetime.fromisoformat(
                    ts_raw.replace("Z", "+00:00")
                ).timestamp()
            except ValueError:
                ts_val = None
        if ts_val is not None:
            if newest_ts is None or ts_val > newest_ts:
                newest_ts = ts_val
            if oldest_ts is None or ts_val < oldest_ts:
                oldest_ts = ts_val
    newest_iso = (
        datetime.fromtimestamp(newest_ts, tz=UTC).isoformat() if newest_ts else None
    )
    oldest_iso = (
        datetime.fromtimestamp(oldest_ts, tz=UTC).isoformat() if oldest_ts else None
    )
    return by_group, hybrid_count, pq_leaf_count, newest_iso, oldest_iso


_CA_HEALTH_EVENT_TYPES = frozenset(
    {"pqc_ca_init_ok", "pqc_ca_init_failed", "pqc_leaf_init_failed"}
)


async def _scan_security_audit_window_24h() -> tuple[list[Any], bool, bool]:
    from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

    cutoff_ns = time.time_ns() - _AGGREGATION_WINDOW_HOURS * 3600 * 1_000_000_000
    try:
        keys = await db.zrevrangebyscore(
            AUDIT_INDEX_SECURITY,
            float("inf"),
            float(cutoff_ns),
            offset=0,
            count=_MAX_HANDSHAKES_SCANNED + 1,
        )
    except Exception as exc:
        _logger.warning("PQC status: ZSET scan failed: %s", exc)
        return [], False, False

    truncated = len(keys) > _MAX_HANDSHAKES_SCANNED
    if truncated:
        keys = list(keys)[:_MAX_HANDSHAKES_SCANNED]
    if not keys:
        return [], False, True

    try:
        payloads = await db.mget(list(keys))
    except Exception as exc:
        _logger.warning("PQC status: mget failed: %s", exc)
        return [], truncated, False

    return list(payloads), truncated, True


def _classify_audit_payloads(
    payloads: list[Any],
) -> tuple[list[dict[str, Any]], str | None, str | None, str | None]:
    handshake_events: list[dict[str, Any]] = []
    last_ok_ts: str | None = None
    last_ca_failure_ts: str | None = None
    last_leaf_failure_ts: str | None = None

    for raw in payloads:
        if raw is None:
            continue
        try:
            evt = json.loads(raw) if isinstance(raw, str | bytes) else raw
        except (ValueError, TypeError):
            continue
        if not isinstance(evt, dict):
            continue
        et = evt.get("event_type")
        if et == "tls_handshake":
            handshake_events.append(evt)
        elif et in _CA_HEALTH_EVENT_TYPES:
            ts = evt.get("timestamp")
            ts_str = ts if isinstance(ts, str) else None
            if et == "pqc_ca_init_ok" and last_ok_ts is None:
                last_ok_ts = ts_str
            elif et == "pqc_ca_init_failed" and last_ca_failure_ts is None:
                last_ca_failure_ts = ts_str
            elif et == "pqc_leaf_init_failed" and last_leaf_failure_ts is None:
                last_leaf_failure_ts = ts_str

    return handshake_events, last_ok_ts, last_ca_failure_ts, last_leaf_failure_ts


def _build_handshakes_window(
    handshake_events: list[dict[str, Any]], truncated: bool
) -> _HandshakesWindow:
    by_group, hybrid_count, pq_leaf_count, newest, oldest = _bucket_handshake_events(
        handshake_events
    )
    total = sum(by_group.values())
    ratio = hybrid_count / total if total > 0 else 0.0
    return _HandshakesWindow(
        total=total,
        window_hours=_AGGREGATION_WINDOW_HOURS,
        by_group=by_group,
        hybrid_pqc_count=hybrid_count,
        hybrid_pqc_ratio=round(ratio, 4),
        pq_leaf_served_count=pq_leaf_count,
        newest_handshake_ts=newest,
        oldest_handshake_ts=oldest,
        truncated=truncated,
    )


async def _aggregate_handshakes_24h() -> _HandshakesWindow | None:
    payloads, truncated, redis_ok = await _scan_security_audit_window_24h()
    if not redis_ok:
        return None
    handshake_events, *_unused = _classify_audit_payloads(payloads)
    return _build_handshakes_window(handshake_events, truncated)


async def _collect_ca_health() -> _CAHealthState:
    payloads, _truncated, redis_ok = await _scan_security_audit_window_24h()
    if not redis_ok:
        return _CAHealthState(
            ca_init_ok=True,
            last_ca_init_failure_ts=None,
            last_leaf_init_failure_ts=None,
            last_ok_ts=None,
        )
    _hs, last_ok_ts, last_ca_fail_ts, last_leaf_fail_ts = _classify_audit_payloads(
        payloads
    )
    return _build_ca_health(last_ok_ts, last_ca_fail_ts, last_leaf_fail_ts)


def _build_ca_health(
    last_ok_ts: str | None,
    last_ca_failure_ts: str | None,
    last_leaf_failure_ts: str | None,
) -> _CAHealthState:
    newest_failure = _max_iso(last_ca_failure_ts, last_leaf_failure_ts)
    if newest_failure is None:
        ca_init_ok = True
    elif last_ok_ts is None:
        ca_init_ok = False
    else:
        ca_init_ok = last_ok_ts >= newest_failure
    return _CAHealthState(
        ca_init_ok=ca_init_ok,
        last_ca_init_failure_ts=last_ca_failure_ts,
        last_leaf_init_failure_ts=last_leaf_failure_ts,
        last_ok_ts=last_ok_ts,
    )


def _max_iso(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def _compute_verdict(
    openssl_state: _OpenSSLState,
    handshakes: _HandshakesWindow | None,
    health: _CAHealthState,
) -> Literal[
    "ACTIVE", "AWAITING_CLIENTS", "DEGRADED", "INACTIVE", "PRISTINE", "FAILED"
]:
    if not health.ca_init_ok:
        return "FAILED"
    if not openssl_state.pqc_available:
        return "INACTIVE"
    if handshakes is None:
        return "DEGRADED"
    if handshakes.total == 0:
        return "PRISTINE"
    if handshakes.hybrid_pqc_count == 0:
        return "AWAITING_CLIENTS"
    return "ACTIVE" if handshakes.hybrid_pqc_ratio >= 0.5 else "DEGRADED"


_PAYLOAD_CACHE: dict[str, Any] = {"payload": None, "computed_at": 0.0}
_PAYLOAD_TTL_SECONDS = 30.0


def peek_cached_pqc_payload() -> dict[str, Any] | None:
    return _PAYLOAD_CACHE.get("payload")


async def compute_pqc_status_payload(force_refresh: bool = False) -> dict[str, Any]:
    now = time.monotonic()
    cached = _PAYLOAD_CACHE["payload"]
    if (
        not force_refresh
        and cached is not None
        and (now - float(_PAYLOAD_CACHE["computed_at"])) < _PAYLOAD_TTL_SECONDS
    ):
        return cached

    openssl_state = await asyncio.to_thread(_collect_openssl_state)
    tls_groups_state = _collect_tls_groups_state()
    pq_listener_state = _collect_pq_listener_state()

    payloads, truncated, redis_ok = await _scan_security_audit_window_24h()
    handshake_events, last_ok_ts, last_ca_fail_ts, last_leaf_fail_ts = (
        _classify_audit_payloads(payloads)
    )

    handshakes: _HandshakesWindow | None
    if not redis_ok:
        handshakes = None
    else:
        handshakes = _build_handshakes_window(handshake_events, truncated)

    health = _build_ca_health(last_ok_ts, last_ca_fail_ts, last_leaf_fail_ts)
    verdict = _compute_verdict(openssl_state, handshakes, health)

    payload = PQCStatusResponse(
        openssl=openssl_state,
        tls_groups=tls_groups_state,
        pq_listener=pq_listener_state,
        handshakes_24h=handshakes,
        health=health,
        verdict=verdict,
    ).model_dump()

    _PAYLOAD_CACHE["payload"] = payload
    _PAYLOAD_CACHE["computed_at"] = now
    return payload


@pqc_status_router.get(
    "/pqc/status",
    response_model=PQCStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="PQC posture + 24h handshake telemetry",
)
@crud_endpoint("pqc status", "get", audit_log=False)
async def get_pqc_status(
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    return await compute_pqc_status_payload()


@pqc_status_router.get(
    "/pqc/listener/status",
    response_model=PQListenerStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="PQ listener flat-file state with override-source attribution",
)
@crud_endpoint("pq listener status", "get", audit_log=False)
async def get_pq_listener_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    return _resolve_listener_status_with_source()


@pqc_status_router.post(
    "/pqc/listener/toggle",
    response_model=TogglePQListenerResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Toggle PQ TLS listener (admin-pq.gadnet). Schedules a server restart",
)
async def toggle_pq_listener(
    current_user: User = Depends(require_roles(["admin"])),
) -> Any:
    from ...core.config import (
        _get_pq_listener_override_path,
        _resolve_pq_listener_enabled,
    )

    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:pq_listener_toggle:{current_user.username}",
        max_requests=1,
        window_seconds=30,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before toggling the PQ listener again."
            )
            % {"remaining": remaining},
        )

    logger = get_module_logger(__name__)
    current_state = _resolve_pq_listener_enabled()
    new_state = not current_state

    if new_state and sys.platform != "win32":
        await _validate_pq_listener_chain()

    override_path = Path(_get_pq_listener_override_path())
    try:
        from ...infrastructure.persistence.atomic_config import write_override_atomic

        write_override_atomic(override_path, "1" if new_state else "0")
    except OSError as exc:
        logger.error("Failed to write PQ listener override: %s", exc, exc_info=True)
        raise HTTPInternalError(
            detail=_("Failed to save PQ listener setting"),
        ) from exc

    logger.info(
        "PQ listener %s by %s",
        "ENABLED" if new_state else "DISABLED",
        current_user.username,
    )

    restart_scheduled = sys.platform != "win32"
    await audit_logger.log_security_event(
        event_type="pq_listener_toggled",
        username=current_user.username,
        details={
            "previous_state": current_state,
            "new_state": new_state,
            "restart_scheduled": restart_scheduled,
        },
        severity="critical",
    )

    if restart_scheduled:
        from .system_control import schedule_detached_app_restart

        spawn_error = await schedule_detached_app_restart("pq_listener_toggle")
        if spawn_error is not None:
            await _rollback_pq_listener_override(
                override_path,
                current_state=current_state,
                new_state=new_state,
                username=current_user.username,
                restart_error=spawn_error,
            )
            raise HTTPInternalError(
                detail=_(
                    "PQ listener toggle aborted: server restart could not be "
                    "started. Setting was rolled back to the previous state."
                ),
            )
    else:
        logger.info(
            "Dev mode (Windows): PQ listener setting saved, manual restart required"
        )

    _PAYLOAD_CACHE["payload"] = None
    _PAYLOAD_CACHE["computed_at"] = 0.0

    from .system_control import RESTART_STATUS_URL

    return standard_response(
        data={
            "pq_listener_enabled": new_state,
            "restart_triggered": restart_scheduled,
            "restart_scheduled": restart_scheduled,
            "restart_status_url": RESTART_STATUS_URL if restart_scheduled else None,
        },
        message=(
            _("PQ listener enabled - server restarting")
            if new_state
            else _("PQ listener disabled - server restarting")
        ),
    )


async def _validate_pq_listener_chain() -> None:
    from ...certificates.ssl_manager import probe_configured_pq_listener

    build_error = await asyncio.to_thread(probe_configured_pq_listener)
    if build_error is not None:
        raise HTTPValidationError(
            detail=_(
                "Cannot enable PQ listener: the ML-DSA-65 leaf chain does not "
                "load (%(reason)s). Re-issue the PQ admin leaf or see the PQ "
                "leaf operator guide."
            )
            % {"reason": build_error},
        )


async def _rollback_pq_listener_override(
    override_path: Path,
    *,
    current_state: bool,
    new_state: bool,
    username: str,
    restart_error: str,
) -> None:
    logger = get_module_logger(__name__)
    try:
        from ...infrastructure.persistence.atomic_config import write_override_atomic

        write_override_atomic(override_path, "1" if current_state else "0")
        logger.warning(
            "PQ listener toggle rolled back to %s after restart failure",
            current_state,
        )
        await audit_logger.log_security_event(
            event_type="pq_listener_toggle_rollback",
            username=username,
            details={
                "previous_state": current_state,
                "attempted_state": new_state,
                "restart_stderr": restart_error[:200],
            },
            severity="high",
        )
    except OSError as rollback_err:
        logger.critical(
            "PQ listener toggle rollback FAILED — override may be inconsistent: %s",
            rollback_err,
            exc_info=True,
        )
        await audit_logger.log_security_event(
            event_type="pq_listener_toggle_rollback_failed",
            username=username,
            details={
                "previous_state": current_state,
                "attempted_state": new_state,
                "rollback_error": str(rollback_err)[:200],
            },
            severity="critical",
        )


@pqc_status_router.post(
    "/pqc/leaf/reissue",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Force re-issue the ML-DSA-65 admin server leaf (admin-pq.gadnet)",
)
async def reissue_pq_admin_leaf(
    current_user: User = Depends(require_roles(["admin"])),
) -> Any:
    from ...certificates.algorithms import pq_supported, pq_supported_reason
    from ...certificates.internal_ca import get_internal_ca_manager

    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:pq_leaf_reissue:{current_user.username}",
        max_requests=1,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before re-issuing again."
            )
            % {"remaining": remaining},
        )

    if not pq_supported():
        reason = pq_supported_reason() or "unknown"
        raise HTTPValidationError(
            detail=_(
                "PQ chain unavailable (%(reason)s). Enable CA_PQ_ENABLED, "
                "provision the ML-DSA-65 Intermediate, then retry."
            )
            % {"reason": reason},
        )

    ca = get_internal_ca_manager()
    try:
        await ca._create_pq_leaf_cert(force=True)
    except Exception as exc:
        _logger.error("PQ leaf re-issue failed: %s", exc, exc_info=True)
        await audit_logger.log_security_event(
            event_type="pqc_leaf_reissue_failed",
            username=current_user.username,
            details={"error": str(exc)[:500]},
            severity="high",
        )
        raise HTTPInternalError(
            detail=_("PQ leaf re-issue failed: %(error)s") % {"error": str(exc)[:200]},
        ) from exc

    fingerprint: str | None = None
    not_after_iso: str | None = None
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization

        cert_bytes = ca.pq_server_cert.read_bytes()
        cert = x509.load_pem_x509_certificate(cert_bytes)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(cert.public_bytes(encoding=serialization.Encoding.DER))
        fingerprint = digest.finalize().hex()
        try:
            not_after_iso = cert.not_valid_after_utc.isoformat()
        except AttributeError:
            not_after_iso = cert.not_valid_after.replace(tzinfo=UTC).isoformat()
    except Exception as exc:
        _logger.warning(
            "PQ leaf re-issue: fingerprint computation failed (cert still rotated): %s",
            exc,
        )

    await audit_logger.log_security_event(
        event_type="pqc_leaf_reissued",
        username=current_user.username,
        details={
            "fingerprint_sha256": fingerprint,
            "expiry": not_after_iso,
            "leaf_path": str(ca.pq_server_cert),
        },
        severity="high",
    )

    _PAYLOAD_CACHE["payload"] = None
    _PAYLOAD_CACHE["computed_at"] = 0.0

    return standard_response(
        data={
            "fingerprint_sha256": fingerprint,
            "expiry": not_after_iso,
            "restart_required": False,
        },
        message=_(
            "PQ admin leaf re-issued — SNI registry refreshes on next handshake."
        ),
    )
