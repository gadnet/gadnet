from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import (
    Criticality,
    ExtensionPolicy,
    PolicyBuilder,
    Store,
    VerificationError,
)

from ..browser.remote_config import SETTINGS_KEY, TRANSPORT_KEY
from ..certificates.internal_ca import get_internal_ca_manager
from ..certificates.manager import _require_client_auth, get_certificate_manager
from ..core.config import (
    WPAgentConfig,
    resolve_wp_agent_relay_url,
    router_hostname,
)
from ..core.database import db
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from . import store
from .errors import (
    WPAgentAuthError,
    WPAgentConfigError,
    WPAgentConflictError,
    WPAgentError,
    WPAgentForbiddenError,
    WPAgentNotFoundError,
    WPAgentValidationError,
)
from .host_settings import default_settings, require_allowed_zone, settings_of
from .models import (
    CreateAgentRequest,
    EnrollBundleResponse,
    EnrollResponse,
    EnrollTokenRecord,
    EnrollTransportBundle,
    HostSettings,
    UpdateAgentRequest,
    WPAgentRecord,
)

_logger = get_module_logger(__name__)
_transport_lock = asyncio.Lock()

WP_AGENT_CERT_TYPE = "wp_agent"
WP_AGENT_CN_PREFIX = "wp-agent:"
MAX_RELAY_AGENTS = 64
_TRANSCRIPT_PREFIX = "gadnet-wp-agent-auth/v1"
_MAX_CLOCK_SKEW_SECONDS = 300


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _parse_token(raw_token: str) -> tuple[str, str]:
    parts = raw_token.strip().split(".", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise WPAgentAuthError("invalid_enrollment_token")
    return parts[0], parts[1]


def wp_agent_chain_policy(store_roots: Store) -> PolicyBuilder:
    ee_policy = (
        ExtensionPolicy.webpki_defaults_ee()
        .require_present(
            x509.ExtendedKeyUsage, Criticality.AGNOSTIC, _require_client_auth
        )
        .require_not_present(x509.SubjectAlternativeName)
    )
    return (
        PolicyBuilder()
        .store(store_roots)
        .extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ee_policy,
        )
    )


def _load_ca_chain_pem() -> str:
    cm = get_certificate_manager()
    root = cm.load_ca_certificate()
    if root is None:
        raise WPAgentConfigError("router_ca_unavailable")
    parts = []
    inter = cm.load_intermediate_ca_certificate()
    if inter is not None:
        parts.append(inter.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    parts.append(root.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    return "".join(parts)


def _extract_cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(attrs) != 1:
        return None
    value = attrs[0].value
    return value if isinstance(value, str) else None


def _validate_csr(
    csr_pem: str, expected_agent_id: str
) -> x509.CertificateSigningRequest:
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise WPAgentValidationError("invalid_csr_pem") from exc

    if not csr.is_signature_valid:
        raise WPAgentValidationError("invalid_csr_signature")

    pub = csr.public_key()
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.key_size < 256:
            raise WPAgentValidationError("csr_ec_key_too_small")
    else:
        raise WPAgentValidationError("unsupported_csr_key_type")

    cn = _extract_cn(csr.subject)
    if cn != f"{WP_AGENT_CN_PREFIX}{expected_agent_id}":
        raise WPAgentValidationError("csr_cn_mismatch")

    for ext in csr.extensions:
        if ext.oid == x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME:
            raise WPAgentValidationError("csr_san_forbidden")
    return csr


async def _sign_agent_csr(
    agent_id: str, csr: x509.CertificateSigningRequest, validity_days: int
) -> EnrollResponse:
    ca_mgr = get_internal_ca_manager()
    result = await ca_mgr._sign_external_public_key(
        public_key=csr.public_key(),
        common_name=f"{WP_AGENT_CN_PREFIX}{agent_id}",
        san_domains=[],
        san_ips=[],
        validity_days=validity_days,
        certificate_type=WP_AGENT_CERT_TYPE,
        extended_key_usages=[ExtendedKeyUsageOID.CLIENT_AUTH],
        eku_critical=False,
        san_critical=False,
        ledger_extra={"wp_agent_id": agent_id},
        cn_in_san=False,
    )
    if not result.get("success"):
        errs = ", ".join(str(e) for e in (result.get("errors") or ["signing_failed"]))
        raise WPAgentError(f"cert_signing_failed: {errs}")

    cert_pem = result.get("certificate_pem") or result.get("certificate") or ""
    if isinstance(cert_pem, (bytes, bytearray)):
        cert_pem = cert_pem.decode("utf-8")
    cert_obj = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    serial_str = str(cert_obj.serial_number)
    not_after_iso = cert_obj.not_valid_after_utc.isoformat(timespec="seconds")
    ca_chain_pem = await asyncio.to_thread(_load_ca_chain_pem)
    return EnrollResponse(
        agent_id=agent_id,
        cert_pem=cert_pem,
        ca_chain_pem=ca_chain_pem,
        cert_serial=serial_str,
        cert_not_after=not_after_iso,
    )


def _enroll_token_ttl(cfg: WPAgentConfig, req: CreateAgentRequest) -> int:
    if req.enroll_token_ttl_seconds is not None:
        return req.enroll_token_ttl_seconds
    if req.install_method != "hosting":
        return cfg.WP_AGENT_ENROLL_TOKEN_TTL_SECONDS
    return min(max(cfg.WP_AGENT_HOSTING_ENROLL_TOKEN_TTL_SECONDS, 60), 86400)


def _require_zone_choice(mode: str, settings: HostSettings) -> None:
    if mode == "direct" and not settings.allowed_zones:
        raise WPAgentValidationError("direct_needs_a_zone")


async def _refresh_zones() -> None:
    from .listener import refresh_wp_agent_zones

    await refresh_wp_agent_zones()


async def create_agent_enrollment(
    req: CreateAgentRequest, actor: str
) -> EnrollBundleResponse:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        raise WPAgentConfigError("wp_agent_disabled")

    timeout_s = (
        req.heartbeat_timeout_s or cfg.WP_AGENT_DEFAULT_HEARTBEAT_TIMEOUT_SECONDS
    )
    settings = req.settings or default_settings()
    _require_zone_choice(req.transport_mode, settings)
    host = router_hostname()

    relay_secret_digest: str | None = None
    if req.transport_mode == "relay":
        relay_url = resolve_wp_agent_relay_url()
        if not relay_url or not relay_url.startswith("wss://"):
            raise WPAgentConfigError("relay_url_not_configured")
        if len(await store.active_relay_secret_digests()) >= MAX_RELAY_AGENTS:
            raise WPAgentValidationError("max_relay_agents_reached")
        raw_settings = await db.get(SETTINGS_KEY)
        if isinstance(raw_settings, dict) and raw_settings.get("requested_enabled"):
            from ..browser.remote_config import relay_url as browser_relay_url

            explicit_wp = cfg.WP_AGENT_RELAY_URL.rstrip("/")
            if explicit_wp and explicit_wp != browser_relay_url():
                raise WPAgentConfigError("wp_agent_relay_url_mismatch")
        async with _transport_lock:
            raw_transport = await db.get(TRANSPORT_KEY)
            if (
                not isinstance(raw_transport, dict)
                or not str(raw_transport.get("channel") or "").strip()
                or not str(raw_transport.get("connector_secret") or "").strip()
            ):
                from ..browser.remote_transport import _fresh

                raw_transport = _fresh()
                await db.set(TRANSPORT_KEY, raw_transport)
        channel_id = str(raw_transport.get("channel") or "").strip()
        if (
            not channel_id
            or not str(raw_transport.get("connector_secret") or "").strip()
        ):
            raise WPAgentConfigError("relay_transport_incomplete")
        agent_relay_secret = secrets.token_urlsafe(32)
        relay_secret_digest = _sha256_hex(agent_relay_secret)
        transport = EnrollTransportBundle(
            mode="relay",
            relay_url=relay_url,
            relay_channel_id=channel_id,
            relay_client_secret=agent_relay_secret,
            server_hostname=host,
        )
    else:
        if not cfg.WP_AGENT_DIRECT_ENABLED:
            raise WPAgentConfigError("direct_listener_disabled")
        transport = EnrollTransportBundle(
            mode="direct",
            direct_url=f"https://{host}:{cfg.WP_AGENT_DIRECT_PORT}",
            server_hostname=host,
        )

    ca_chain_pem = await asyncio.to_thread(_load_ca_chain_pem)
    agent_id = str(uuid4())
    now = datetime.now(UTC)
    token_ttl = _enroll_token_ttl(cfg, req)
    expires_at = now + timedelta(seconds=token_ttl)

    record = WPAgentRecord(
        agent_id=agent_id,
        label=req.label.strip(),
        site_url=req.site_url.strip(),
        transport_mode=req.transport_mode,
        status="pending",
        heartbeat_timeout_s=timeout_s,
        relay_secret_digest=relay_secret_digest,
        settings=settings,
        created_by=actor,
        created_at=now.isoformat(timespec="seconds"),
    )
    token_id = secrets.token_hex(8)
    token_secret = secrets.token_urlsafe(32)
    full_token = f"{token_id}.{token_secret}"
    tok_record = EnrollTokenRecord(
        token_id=token_id,
        token_hash=_sha256_hex(full_token),
        agent_id=agent_id,
        created_by=actor,
        created_at=now.isoformat(timespec="seconds"),
        expires_at=expires_at.isoformat(timespec="seconds"),
    )

    await store.save_enroll_token(tok_record, token_ttl)
    try:
        await store.save_agent(record)
    except Exception:
        await store.delete_enroll_token(token_id)
        raise

    try:
        await audit_logger.log_security_event(
            event_type="wp_agent_enroll_token_created",
            severity="info",
            details={
                "agent_id": agent_id,
                "label": record.label,
                "transport_mode": record.transport_mode,
                "install_method": req.install_method,
                "token_id": token_id,
                "actor": actor,
            },
            username=actor,
        )
    except Exception:
        await store.delete_agent_record(agent_id)
        await store.delete_enroll_token(token_id)
        raise

    if req.transport_mode == "relay":
        try:
            from ..browser.remote_connector import notify_wp_agent_relay_secrets_changed

            notify_wp_agent_relay_secrets_changed()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("wp-agent connector wakeup skipped: %s", exc)
    else:
        await _refresh_zones()

    return EnrollBundleResponse(
        agent_id=agent_id,
        label=record.label,
        enroll_token=full_token,
        expires_at=expires_at.isoformat(timespec="seconds"),
        ca_chain_pem=ca_chain_pem,
        heartbeat_timeout_s=timeout_s,
        transport=transport,
    )


async def enroll_agent_csr(
    raw_token: str, csr_pem: str, source_ip: str | None = None
) -> EnrollResponse:
    token_id, _ = _parse_token(raw_token)
    tok = await store.get_enroll_token(token_id)
    if tok is None:
        raise WPAgentAuthError("invalid_or_expired_token")

    if not hmac.compare_digest(tok.token_hash, _sha256_hex(raw_token.strip())):
        raise WPAgentAuthError("invalid_or_expired_token")

    expires = datetime.fromisoformat(tok.expires_at)
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    remaining = (expires - datetime.now(UTC)).total_seconds()
    if remaining < 0:
        raise WPAgentAuthError("token_expired")

    record = await store.get_agent(tok.agent_id)
    if record is None or record.status == "revoked":
        raise WPAgentForbiddenError("agent_not_enrollable")
    if source_ip is not None:
        await require_allowed_zone(record, source_ip)

    csr = await asyncio.to_thread(_validate_csr, csr_pem, tok.agent_id)

    consumed = await store.consume_enroll_token(token_id, int(remaining) + 60)
    if not consumed:
        raise WPAgentAuthError("token_already_used")

    response = await _sign_agent_csr(
        tok.agent_id, csr, settings_of(record).cert_validity_days
    )
    async with store.edit_agent(tok.agent_id) as edit:
        record = edit.record
        record.cert_serial = response.cert_serial
        record.cert_not_after = response.cert_not_after
        record.pending_cert_serial = record.pending_cert_not_after = None
        record.status = "online"
        record.last_seen_at = _now_iso()
        record.last_boot_id, record.last_seq = None, 0
        record.lost_frames = 0

    await audit_logger.log_security_event(
        event_type="wp_agent_enrolled",
        severity="info",
        details={
            "agent_id": record.agent_id,
            "label": record.label,
            "cert_serial": response.cert_serial,
            "cert_not_after": response.cert_not_after,
        },
    )
    return response


def _verify_wp_agent_chain_sync(
    cert_pem: str,
) -> tuple[str, x509.Certificate, x509.Certificate]:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise WPAgentAuthError("invalid_certificate_pem") from exc

    cn = _extract_cn(cert.subject)
    if not cn or not cn.startswith(WP_AGENT_CN_PREFIX):
        raise WPAgentAuthError("invalid_agent_cn")
    agent_id = cn[len(WP_AGENT_CN_PREFIX) :].strip()
    if not agent_id:
        raise WPAgentAuthError("invalid_agent_cn")

    try:
        cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        pass
    else:
        raise WPAgentAuthError("agent_cert_san_forbidden")

    cm = get_certificate_manager()
    root = cm.load_ca_certificate()
    if root is None:
        raise WPAgentConfigError("router_ca_unavailable")
    inter = cm.load_intermediate_ca_certificate()
    intermediates = [inter] if inter is not None else []
    try:
        verifier = wp_agent_chain_policy(Store([root])).build_client_verifier()
        verified = verifier.verify(cert, intermediates)
    except (VerificationError, ValueError, TypeError) as exc:
        raise WPAgentAuthError("agent_cert_chain_invalid") from exc

    issuer = verified.chain[1] if len(verified.chain) > 1 else root
    return agent_id, cert, issuer


async def verify_agent_cert(cert_pem: str) -> tuple[str, x509.Certificate]:
    agent_id, cert, issuer = await asyncio.to_thread(
        _verify_wp_agent_chain_sync, cert_pem
    )
    serial_str = str(cert.serial_number)

    cm = get_certificate_manager()
    if not await cm._revocation_checker.check_certificate_revocation(
        cert, issuer=issuer
    ):
        raise WPAgentForbiddenError("agent_cert_revoked")

    row = await get_internal_ca_manager().get_certificate_by_serial(cert.serial_number)
    if not isinstance(row, dict):
        raise WPAgentAuthError("agent_cert_unknown")
    if row.get("certificate_type") != WP_AGENT_CERT_TYPE:
        raise WPAgentForbiddenError("agent_cert_wrong_type")
    if row.get("status") == "revoked":
        raise WPAgentForbiddenError("agent_cert_revoked")

    record = await store.get_agent(agent_id)
    if record is None:
        raise WPAgentForbiddenError("agent_not_registered")
    if record.status == "revoked":
        raise WPAgentForbiddenError("agent_revoked")
    if serial_str not in (record.cert_serial, record.pending_cert_serial):
        raise WPAgentForbiddenError("agent_cert_superseded")
    return agent_id, cert


def build_pop_transcript(
    *, agent_id: str, nonce_b64: str, server_cert_sha256: str, ts_iso: str
) -> bytes:
    return (
        f"{_TRANSCRIPT_PREFIX}\n{agent_id}\n{nonce_b64}\n"
        f"{server_cert_sha256.lower()}\n{ts_iso}"
    ).encode()


def verify_pop_signature(
    cert_obj: x509.Certificate,
    *,
    agent_id: str,
    nonce_b64: str,
    server_cert_sha256: str,
    ts_iso: str,
    sig_b64: str,
) -> None:
    try:
        ts_val = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
        if ts_val.tzinfo is None:
            ts_val = ts_val.replace(tzinfo=UTC)
    except ValueError as exc:
        raise WPAgentAuthError("invalid_auth_timestamp") from exc

    skew = abs((datetime.now(UTC) - ts_val).total_seconds())
    if skew > _MAX_CLOCK_SKEW_SECONDS:
        raise WPAgentAuthError("auth_timestamp_skew")

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise WPAgentAuthError("invalid_signature_encoding") from exc

    transcript = build_pop_transcript(
        agent_id=agent_id,
        nonce_b64=nonce_b64,
        server_cert_sha256=server_cert_sha256,
        ts_iso=ts_iso,
    )
    pub = cert_obj.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig_bytes, transcript, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig_bytes, transcript)
        else:
            raise WPAgentAuthError("unsupported_cert_key_type")
    except InvalidSignature as exc:
        raise WPAgentAuthError("invalid_pop_signature") from exc


async def reenroll_agent_csr(
    agent_id: str, current_serial: str, csr_pem: str, source_ip: str | None = None
) -> EnrollResponse:
    await promote_agent_cert(agent_id, current_serial)
    record = await store.get_agent(agent_id)
    if record is None or record.status == "revoked":
        raise WPAgentForbiddenError("agent_not_active")
    if source_ip is not None:
        await require_allowed_zone(record, source_ip)
    if record.cert_serial != current_serial:
        raise WPAgentForbiddenError("agent_cert_superseded")

    csr = await asyncio.to_thread(_validate_csr, csr_pem, agent_id)
    response = await _sign_agent_csr(
        agent_id, csr, settings_of(record).cert_validity_days
    )
    async with store.edit_agent(agent_id) as edit:
        if edit.record.cert_serial != current_serial:
            raise WPAgentForbiddenError("agent_cert_superseded")
        edit.record.pending_cert_serial = response.cert_serial
        edit.record.pending_cert_not_after = response.cert_not_after
        edit.record.last_seen_at = _now_iso()

    await audit_logger.log_security_event(
        event_type="wp_agent_reenrolled",
        severity="info",
        details={
            "agent_id": agent_id,
            "old_serial": current_serial,
            "new_serial": response.cert_serial,
            "cert_not_after": response.cert_not_after,
        },
    )
    return response


async def promote_agent_cert(agent_id: str, serial: str) -> None:
    record = await store.get_agent(agent_id)
    if record is None or record.pending_cert_serial != serial:
        return
    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        if record.pending_cert_serial != serial:
            return
        record.cert_serial = serial
        record.cert_not_after = record.pending_cert_not_after
        record.pending_cert_serial = None
        record.pending_cert_not_after = None


async def acknowledge_alerts(agent_id: str, event_ids: set[str], actor: str) -> int:
    async with store.edit_agent(agent_id, allow_revoked=True) as edit:
        matched = await edit.acknowledge(
            lambda a: a.get("event_id") in event_ids, actor, _now_iso()
        )
        if not matched:
            raise WPAgentNotFoundError("alert_not_found")
        if edit.record.status in ("online", "degraded"):
            await edit.settle_status()
    return matched


async def acknowledge_alert(agent_id: str, event_id: str, actor: str) -> None:
    await acknowledge_alerts(agent_id, {event_id}, actor)


async def approve_agent_baseline(
    agent_id: str, baseline_hash: str, actor: str
) -> WPAgentRecord:
    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        if not record.latest_baseline_hash:
            raise WPAgentValidationError("no_baseline_hash_reported")
        if record.latest_baseline_hash != baseline_hash:
            raise WPAgentConflictError("baseline_changed_since_shown")
        old_pin = record.pinned_baseline_hash
        record.pinned_baseline_hash = baseline_hash
        if record.release_ok is False:
            record.release_ok = None
        edit.clear_condition("baseline")
        await edit.acknowledge(
            lambda a: a.get("reason") == "baseline_hash_changed", actor, _now_iso()
        )
        if record.status in ("online", "degraded"):
            await edit.settle_status()
    await audit_logger.log_security_event(
        event_type="wp_agent_baseline_approved",
        severity="info",
        details={
            "agent_id": agent_id,
            "label": record.label,
            "old_pinned_baseline_hash": old_pin,
            "new_pinned_baseline_hash": record.pinned_baseline_hash,
            "actor": actor,
        },
        username=actor,
    )
    return record


async def update_agent_settings(
    agent_id: str, req: UpdateAgentRequest, actor: str
) -> tuple[WPAgentRecord, set[str]]:
    from .stream import close_agent_stream

    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        _require_zone_choice(record.transport_mode, req.settings)
        old = settings_of(record).model_dump()
        new = req.settings.model_dump()
        changed = {name for name, value in new.items() if old[name] != value}
        fields = {
            "label": req.label.strip(),
            "site_url": req.site_url.strip(),
            "heartbeat_timeout_s": req.heartbeat_timeout_s,
        }
        for name, value in fields.items():
            if getattr(record, name) != value:
                changed.add(name)
                setattr(record, name, value)
        record.settings = HostSettings(**new)
    if record.transport_mode == "direct" and "allowed_zones" in changed:
        await _refresh_zones()
        await close_agent_stream(agent_id, reason="settings_changed")
    if ("tunnel_enabled" in changed and not record.settings.tunnel_enabled) or (
        "tunnel_require_mtls" in changed and record.settings.tunnel_require_mtls
    ):
        from .plugin_host import withdraw_sessions_for_agent

        await withdraw_sessions_for_agent(agent_id)
    if changed:
        await audit_logger.log_security_event(
            event_type="wp_agent_settings_updated",
            severity="info",
            details={
                "agent_id": agent_id,
                "label": record.label,
                "keys": sorted(changed),
                "actor": actor,
            },
            username=actor,
        )
    return record, changed


async def _revoke_in_ca(serial: str, actor: str) -> bool:
    try:
        result = await get_internal_ca_manager().revoke_certificate(
            int(serial), reason="cessation_of_operation", actor=actor
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("wp-agent CA revocation of %s failed: %s", serial, exc)
        return False
    if not result.get("success"):
        _logger.warning(
            "wp-agent CA revocation of %s refused: %s", serial, result.get("error")
        )
        return False
    return True


async def revoke_agent(agent_id: str, actor: str) -> WPAgentRecord:
    from .stream import close_agent_stream

    async with store.edit_agent(agent_id, allow_revoked=True) as edit:
        record = edit.record
        if record.status != "revoked":
            record.status = "revoked"
            record.revoked_at = _now_iso()
            record.revoked_by = actor
        record.relay_secret_digest = None
    await close_agent_stream(agent_id, reason="revoked")
    from .plugin_host import withdraw_sessions_for_agent

    await withdraw_sessions_for_agent(agent_id)
    if record.transport_mode == "direct":
        await _refresh_zones()
    else:
        try:
            from ..browser.remote_connector import notify_wp_agent_relay_secrets_changed

            notify_wp_agent_relay_secrets_changed()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("wp-agent connector wakeup skipped: %s", exc)

    serials = [s for s in (record.cert_serial, record.pending_cert_serial) if s]
    results = [await _revoke_in_ca(serial, actor) for serial in serials]
    async with store.edit_agent(agent_id, allow_revoked=True) as edit:
        record = edit.record
        record.ca_revocation_failed = not all(results)

    await audit_logger.log_security_event(
        event_type="wp_agent_revoked",
        severity="high",
        details={
            "agent_id": agent_id,
            "label": record.label,
            "cert_serials": serials,
            "ca_revocation_failed": record.ca_revocation_failed,
            "actor": actor,
        },
        username=actor,
    )
    return record


async def delete_agent(agent_id: str, actor: str) -> None:
    record = await store.delete_agent_record(agent_id)
    if record.transport_mode == "direct":
        await _refresh_zones()
    else:
        try:
            from ..browser.remote_connector import notify_wp_agent_relay_secrets_changed

            notify_wp_agent_relay_secrets_changed()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("wp-agent connector wakeup skipped: %s", exc)
    await audit_logger.log_security_event(
        event_type="wp_agent_deleted",
        severity="info",
        details={"agent_id": agent_id, "label": record.label, "actor": actor},
        username=actor,
    )
