import asyncio
import hashlib
import json
import secrets
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from functools import partial
from typing import Any
from urllib.parse import urlparse

from py_vapid import Vapid as VapidSigner
from pywebpush import WebPushException, webpush

from api.core.database import db
from api.infrastructure.crypto.vapid import VapidKeypair, get_or_create_keypair
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.notifications.dispatch import delivery_key as _delivery_key

logger = get_module_logger(__name__)

_VAPID_SIGNER: tuple[str, VapidSigner] | None = None

_PUSH_SUBSCRIPTION_PREFIX = "push_subscription:"
_PUSH_RECEIPT_PREFIX = "push_receipt:"
_PUSH_JOB_PREFIX = "push_job:"

_DEAD_SUBSCRIPTION_STATUSES = frozenset({404, 410})

_PAYLOAD_TOO_LARGE = 413

_RATE_LIMITED = 429

_WNS_HOST_SUFFIX = "notify.windows.com"

_PUSH_PLAINTEXT_MAX_OCTETS = 3993
_TRIM_MARK = "\u2026"

_VAPID_SUBJECT_DEFAULT = "https://gadnet.pl"

_DIAGNOSTIC_RESPONSE_HEADERS = (
    "x-wns-error-description",
    "x-wns-status",
    "x-wns-notificationstatus",
    "x-wns-msg-id",
    "retry-after",
)
_DEFAULT_RETRY_AFTER_SECONDS = 60
_MAX_RETRY_AFTER_SECONDS = 600

_REQUEST_TIMEOUT_STATUS = 408

_PUSH_RETRY_ZSET = "push_retry"

_PUSH_DEAD_LETTER_ZSET = "push_dead_letter"
_DEAD_LETTER_RETENTION_SECONDS = 7 * 24 * 3600

_DEFAULT_PUSH_HOST_SUFFIXES: tuple[str, ...] = (
    "fcm.googleapis.com",
    "updates.push.services.mozilla.com",
    "notify.windows.com",
    "web.push.apple.com",
    "push.apple.com",
)


class PushEndpointRefusedError(Exception):
    pass


def push_endpoint_allowed_hosts() -> tuple[str, ...]:
    from api.core.config import _get_system_value

    raw = _get_system_value("PUSH_ENDPOINT_ALLOWED_HOSTS", "") or ""
    configured = tuple(
        h.strip().lower().lstrip(".") for h in str(raw).split(",") if h.strip()
    )
    return configured or _DEFAULT_PUSH_HOST_SUFFIXES


def _host_is_numeric_form(host: str) -> bool:
    last = host.rstrip(".").rsplit(".", 1)[-1]
    if last.isdigit():
        return True
    return last.startswith("0x") and all(c in "0123456789abcdef" for c in last[2:])


def push_endpoint_syntax_error(url: str) -> str | None:
    import ipaddress

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return "Push endpoint is not a valid URL"
    if parsed.scheme != "https":
        return "Push endpoint must use https"
    if parsed.username is not None or parsed.password is not None:
        return "Push endpoint must not carry credentials"
    if port is not None and not 0 < port < 65536:
        return "Push endpoint port is invalid"
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return "Push endpoint has no host"
    if host == "localhost" or host.endswith(".localhost"):
        return "Push endpoint host is not allowed"
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return "Push endpoint host must be a name, not an address"
    except ValueError:
        pass
    if _host_is_numeric_form(host):
        return "Push endpoint host is not allowed"
    allowed = push_endpoint_allowed_hosts()
    if not any(host == a or host.endswith("." + a) for a in allowed):
        return "Push endpoint host is not in the allowed list"
    return None


def _address_is_public(raw: str) -> bool:
    import ipaddress

    try:
        ip = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_global
        and not ip.is_multicast
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def push_endpoint_resolution_error(url: str) -> str | None:
    import socket

    parsed = urlparse(url)
    host = (parsed.hostname or "").rstrip(".")
    if not host:
        return "Push endpoint has no host"
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return "Push endpoint host does not resolve"
    if not infos:
        return "Push endpoint host does not resolve"
    for info in infos:
        if not _address_is_public(str(info[4][0])):
            return "Push endpoint host resolves to a non-public address"
    return None


def _guarded_push_session():
    import requests

    class _GuardedPushSession(requests.Session):
        def request(self, method, url, *args, **kwargs):
            reason = push_endpoint_syntax_error(url) or push_endpoint_resolution_error(
                url
            )
            if reason:
                raise PushEndpointRefusedError(reason)
            kwargs["allow_redirects"] = False
            return super().request(method, url, *args, **kwargs)

    return _GuardedPushSession()


def _push_request_timeout() -> tuple[float, float]:
    from api.core.config import _get_system_value

    try:
        total = max(1.0, float(_get_system_value("PUSH_REQUEST_TIMEOUT_SEC", "10")))
    except (TypeError, ValueError):
        total = 10.0
    return (min(5.0, total / 2), total)


def _retry_policy() -> tuple[int, int, int]:
    from api.core.config import _get_system_value

    def _int(name: str, default: int, floor: int) -> int:
        try:
            return max(floor, int(_get_system_value(name, str(default))))
        except (TypeError, ValueError):
            return default

    return (
        _int("PUSH_MAX_ATTEMPTS", 5, 1),
        _int("PUSH_RETRY_BASE_SEC", 15, 1),
        _int("PUSH_RETRY_MAX_SEC", 600, 1),
    )


def _backoff_seconds(attempt: int) -> int:
    _, base, ceiling = _retry_policy()
    return min(ceiling, base * (2 ** max(0, attempt)))


def _is_transient_status(status: int | None) -> bool:
    if status is None:
        return False
    return status >= 500 or status == _REQUEST_TIMEOUT_STATUS


async def _schedule_retry(
    job_data: dict, target_keys: list[str], *, attempt: int, delay: int
) -> bool:
    if not target_keys:
        return False
    retry_job = dict(job_data)
    retry_job["target_keys"] = list(target_keys)
    retry_job.pop("targets", None)
    retry_job["attempt"] = attempt
    due = datetime.now(UTC).timestamp() + max(1, delay)
    try:
        await db.zadd(_PUSH_RETRY_ZSET, json.dumps(retry_job, sort_keys=True), due)
        logger.info(
            "Push retry scheduled: %d target(s), attempt %d, in %ds",
            len(target_keys),
            attempt,
            delay,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Could not schedule push retry: {exc}")
        return False


async def _drain_due_retries() -> int:
    now = datetime.now(UTC).timestamp()
    try:
        due = await db.zrevrangebyscore(_PUSH_RETRY_ZSET, 0, now, count=50)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Could not read push retry index: {exc}")
        return 0

    moved = 0
    for member in due or []:
        try:
            job = json.loads(member)
        except Exception:  # noqa: BLE001
            await db.zrem(_PUSH_RETRY_ZSET, member)
            continue
        try:
            await db.rpush("push_queue", job)
            await db.zrem(_PUSH_RETRY_ZSET, member)
            moved += 1
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Could not requeue a due push retry: {exc}")
            break
    if moved:
        logger.info("Requeued %d due push retry job(s)", moved)
    return moved


def _presentation(job_data: dict) -> dict:
    level = job_data.get("level")
    if level == "alert":
        return {"requireInteraction": True}
    if level == "info":
        return {"requireInteraction": False}
    return {}


async def _dead_letter(job_data: dict, target_keys: list[str], reason: str) -> None:
    now = datetime.now(UTC)
    entry = {
        "type": job_data.get("type"),
        "title": job_data.get("title"),
        "severity": job_data.get("severity"),
        "target_keys": list(target_keys),
        "attempts": job_data.get("attempt", 0),
        "reason": reason[:300],
        "at": now.isoformat(),
    }
    try:
        await db.zadd(
            _PUSH_DEAD_LETTER_ZSET, json.dumps(entry, sort_keys=True), now.timestamp()
        )
        await db.zremrangebyscore(
            _PUSH_DEAD_LETTER_ZSET, 0, now.timestamp() - _DEAD_LETTER_RETENTION_SECONDS
        )
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Could not dead-letter a push job: {exc}")

    severity = str(job_data.get("severity") or "").strip().lower()
    logger.error(
        "Push permanently undelivered after %s attempt(s): type=%s severity=%s "
        "targets=%d reason=%s",
        job_data.get("attempt", 0),
        job_data.get("type"),
        severity or "unknown",
        len(target_keys),
        reason[:200],
    )
    if severity in ("high", "critical"):
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="push_threat_undelivered",
                username="push_worker",
                details={
                    "notification_type": job_data.get("type"),
                    "title": job_data.get("title"),
                    "severity": severity,
                    "attempts": job_data.get("attempt", 0),
                    "targets": len(target_keys),
                    "reason": reason[:300],
                },
                severity="high",
            )
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Could not audit an undelivered threat push: {exc}")


PUSH_LAST_PRUNE_KEY = "push:last_prune"
_PRUNE_FLAG_TTL = 30 * 24 * 3600


async def _record_prune(sub_key: str, status: int | None) -> None:
    try:
        await db.set(
            PUSH_LAST_PRUNE_KEY,
            {
                "endpoint_hash": sub_key.rsplit(":", 1)[-1],
                "status": status,
                "at": datetime.now(UTC).isoformat(),
            },
            expire=_PRUNE_FLAG_TTL,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Could not record the subscription prune: {exc}")

    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="webpush_subscription_pruned",
            username="push_worker",
            details={
                "endpoint_hash": sub_key.rsplit(":", 1)[-1],
                "status": status,
                "reason": (
                    "push service reports the endpoint is gone; the browser most "
                    "likely lost its service worker registration or rotated the "
                    "subscription"
                ),
            },
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Could not audit the subscription prune: {exc}")


def _receipt_ttl() -> int:
    from api.core.config import _get_system_value

    try:
        return max(60, int(_get_system_value("PUSH_RECEIPT_TTL_SECONDS", "3600")))
    except (TypeError, ValueError):
        return 3600


def _push_ttl_seconds() -> int:
    from api.core.config import _get_system_value

    try:
        return max(0, int(_get_system_value("PUSH_TTL_SECONDS", "86400")))
    except (TypeError, ValueError):
        return 86400


def _notification_tag(job_data: dict, job_id: str) -> str:
    explicit = str(job_data.get("tag") or "").strip()
    if explicit:
        return explicit[:128]
    return f"gadnet-{job_data.get('type', 'alert')}-{job_id}"[:128]


def _notification_actions(job_data: dict) -> list[dict[str, str]]:
    if not job_data.get("url"):
        return []
    from api.i18n import gettext as _

    return [
        {"action": "view", "title": _("Why am I seeing this?")},
        {"action": "dismiss", "title": _("Dismiss")},
    ]


def _service_headers(endpoint: str, ttl: int) -> dict[str, str]:
    host = (urlparse(endpoint).hostname or "").lower()
    if host == _WNS_HOST_SUFFIX or host.endswith("." + _WNS_HOST_SUFFIX):
        return {"X-WNS-Cache-Policy": "cache" if ttl > 0 else "no-cache"}
    return {}


def _urgency_headers(job_data: dict) -> dict[str, str]:
    return {"Urgency": "high"} if job_data.get("level") == "alert" else {}


def _vapid_subject() -> str:
    from api.core.config import _get_system_value

    value = str(
        _get_system_value("PUSH_VAPID_SUBJECT", _VAPID_SUBJECT_DEFAULT) or ""
    ).strip()
    lowered = value.lower()
    if (lowered.startswith("https://") and len(value) > len("https://")) or (
        lowered.startswith("mailto:") and "@" in value
    ):
        return value
    if value:
        logger.warning(
            f"PUSH_VAPID_SUBJECT {value!r} is not an https: or mailto: URI; "
            f"using {_VAPID_SUBJECT_DEFAULT}"
        )
    return _VAPID_SUBJECT_DEFAULT


def _serialize_push_payload(payload: dict) -> str:

    def dump(value: dict) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    def size(value: dict) -> int:
        return len(dump(value).encode("utf-8"))

    for field in ("body", "title"):
        if size(payload) <= _PUSH_PLAINTEXT_MAX_OCTETS:
            break
        value = payload.get(field)
        if not isinstance(value, str) or not value:
            continue
        raw = value.encode("utf-8")

        def trimmed(keep: int, raw: bytes = raw, field: str = field) -> dict:
            return {
                **payload,
                field: raw[:keep].decode("utf-8", "ignore") + _TRIM_MARK,
            }

        lo, hi = 0, len(raw) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if size(trimmed(mid)) <= _PUSH_PLAINTEXT_MAX_OCTETS:
                lo = mid
            else:
                hi = mid - 1
        payload = trimmed(lo)
    excess = size(payload) - _PUSH_PLAINTEXT_MAX_OCTETS
    if excess > 0:
        raise ValueError(
            f"push payload exceeds one aes128gcm record by {excess} octets"
        )
    return dump(payload)


def _failure_detail(exc: WebPushException) -> str:
    parts = [str(exc)]
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None) or {}
    for name in _DIAGNOSTIC_RESPONSE_HEADERS:
        try:
            value = headers.get(name)
        except (AttributeError, TypeError):
            value = None
        if value:
            parts.append(f"{name}={value}")
    return " | ".join(parts)


def _subscription_key(user_uuid: str, endpoint: str) -> str:
    digest = hashlib.sha256(endpoint.encode("utf-8")).hexdigest()
    return f"{_PUSH_SUBSCRIPTION_PREFIX}{user_uuid}:{digest}"


async def _record_delivery(
    sub_key: str, *, status: int | None, outcome: str, reason: str = ""
) -> None:
    try:
        await db.set(
            _delivery_key(sub_key),
            {
                "status": status,
                "outcome": outcome,
                "reason": reason[:200],
                "at": datetime.now(UTC).isoformat(),
            },
            expire=_receipt_ttl(),
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Could not record delivery state for {sub_key}: {exc}")


async def _update_job(job_id: str, entry: dict) -> None:
    if not job_id:
        return
    try:
        key = f"{_PUSH_JOB_PREFIX}{job_id}"
        summary = await db.get(key) or {"results": []}
        summary.setdefault("results", []).append(entry)
        summary["updated_at"] = datetime.now(UTC).isoformat()
        await db.set(key, summary, expire=_receipt_ttl())
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Could not update push job {job_id}: {exc}")


async def _finalize_target(
    job_id: str, sub_key: str, *, status: int | None, outcome: str, reason: str = ""
) -> None:
    await _record_delivery(sub_key, status=status, outcome=outcome, reason=reason)
    await _update_job(
        job_id, {"sub_key": sub_key, "status": status, "outcome": outcome}
    )


def _build_vapid(private_pem: str) -> VapidSigner:
    pem = private_pem.strip()
    if "-----BEGIN" in pem:
        return VapidSigner.from_pem(pem.encode("ascii"))
    return VapidSigner.from_string(pem)


def _vapid_signer(keypair) -> VapidSigner:
    global _VAPID_SIGNER
    if _VAPID_SIGNER is not None and _VAPID_SIGNER[0] == keypair.public_b64url:
        return _VAPID_SIGNER[1]
    signer = _build_vapid(keypair.private_pem)
    _VAPID_SIGNER = (keypair.public_b64url, signer)
    return signer


def reset_vapid_signer() -> None:
    global _VAPID_SIGNER
    _VAPID_SIGNER = None


@dataclass(repr=False)
class _PushPass:

    job_data: dict[str, Any]
    job_id: str
    keypair: VapidKeypair
    vapid: VapidSigner
    ttl: int
    push_ttl: int
    request_timeout: tuple[float, float]
    attempt: int
    max_attempts: int
    retry_delay: int
    retry_targets: list[str] = dataclass_field(default_factory=list)
    retry_reason: str = ""


async def _load_push_targets(job_data: dict[str, Any]) -> list[tuple[str, dict]]:
    targets: list[tuple[str, dict]] = []
    for sub_key in job_data.get("target_keys", []):
        sub = await db.get(sub_key)
        if sub:
            targets.append((sub_key, sub))
    if not targets:
        targets = [("", t) for t in job_data.get("targets", [])]
    return targets


async def _stale_push_target(
    ctx: _PushPass, sub_key: str, target: dict, endpoint: str
) -> bool:
    pinned = target.get("vapid_public_key")
    if pinned and pinned != ctx.keypair.public_b64url:
        logger.warning(
            "Skipping push to %s...: subscription pinned VAPID key %s..., server now holds %s...",
            endpoint[:30],
            pinned[:12],
            ctx.keypair.public_b64url[:12],
        )
        await _finalize_target(
            ctx.job_id,
            sub_key,
            status=None,
            outcome="expired",
            reason="subscription was created with a different VAPID key; the device must enable notifications again",
        )
        return True
    return False


async def _create_push_receipt(ctx: _PushPass, sub_key: str) -> str:
    receipt_id = secrets.token_urlsafe(24)
    try:
        await db.set(
            f"{_PUSH_RECEIPT_PREFIX}{receipt_id}",
            {
                "sub_key": sub_key,
                "job_id": ctx.job_id,
                "sent_at": datetime.now(UTC).isoformat(),
            },
            expire=ctx.ttl,
        )
    except Exception as exc:
        logger.debug(f"Could not store push receipt: {exc}")
        receipt_id = ""
    return receipt_id


def _build_push_payload(job_data: dict[str, Any], job_id: str, receipt_id: str) -> str:
    return _serialize_push_payload(
        {
            **_presentation(job_data),
            "title": job_data.get("title", "GADNET Alert"),
            "body": job_data.get("body", ""),
            "timestamp": job_data.get("timestamp"),
            "receipt_id": receipt_id,
            "tag": _notification_tag(job_data, job_id),
            "actions": _notification_actions(job_data),
            "data": {
                "event_type": job_data.get("type"),
                "domain": job_data.get("domain"),
                "url": job_data.get("url"),
                "topic": job_data.get("topic"),
                "level": job_data.get("level"),
            },
        }
    )


def _send_push(
    ctx: _PushPass,
    endpoint: str,
    keys: dict,
    payload_json: str,
    vapid_sub: str,
    push_headers: dict,
) -> Any:
    session = _guarded_push_session()
    try:
        return webpush(
            subscription_info={"endpoint": endpoint, "keys": keys},
            data=payload_json,
            vapid_private_key=ctx.vapid,
            vapid_claims={"sub": vapid_sub},
            ttl=ctx.push_ttl,
            headers=push_headers,
            timeout=ctx.request_timeout,
            requests_session=session,
        )
    finally:
        session.close()


async def _dispatch_push(
    ctx: _PushPass, endpoint: str, keys: dict, payload_json: str
) -> Any:
    vapid_sub = _vapid_subject()
    push_headers = {
        **_service_headers(endpoint, ctx.push_ttl),
        **_urgency_headers(ctx.job_data),
    }
    dispatch = partial(
        _send_push, ctx, endpoint, keys, payload_json, vapid_sub, push_headers
    )
    return await asyncio.get_running_loop().run_in_executor(None, dispatch)


async def _handle_push_response(
    ctx: _PushPass, sub_key: str, endpoint: str, response: Any
) -> None:
    status = getattr(response, "status_code", None)
    if response.ok:
        await _finalize_target(ctx.job_id, sub_key, status=status, outcome="accepted")
    elif _is_transient_status(status) and sub_key:
        logger.warning(
            f"Push delivery transiently failed for {endpoint[:30]}... status={status}; will retry"
        )
        await _record_delivery(
            sub_key,
            status=status,
            outcome="failed",
            reason=f"transient status {status}, retrying",
        )
        ctx.retry_targets.append(sub_key)
        ctx.retry_reason = ctx.retry_reason or f"status {status}"
    else:
        logger.warning(f"Push delivery failed for {endpoint[:30]}... status={status}")
        await _finalize_target(ctx.job_id, sub_key, status=status, outcome="failed")


async def _expire_push_target(ctx: _PushPass, sub_key: str, status: int) -> None:
    if sub_key:
        logger.info(f"Removing dead subscription ({status}): {sub_key}")
        await db.delete(sub_key)
        await db.delete(_delivery_key(sub_key))
        await _record_prune(sub_key, status)
    else:
        logger.warning(
            f"Push endpoint is dead ({status}) but the subscription key is unknown; cannot prune"
        )
    await _update_job(
        ctx.job_id, {"sub_key": sub_key, "status": status, "outcome": "expired"}
    )


async def _rate_limited_push_target(
    ctx: _PushPass, sub_key: str, endpoint: str, ex: WebPushException, status: int
) -> None:
    retry_after = _DEFAULT_RETRY_AFTER_SECONDS
    try:
        header = ex.response.headers.get("Retry-After")
        if header:
            retry_after = min(_MAX_RETRY_AFTER_SECONDS, max(1, int(header)))
    except (AttributeError, TypeError, ValueError):
        pass
    logger.warning(
        f"Push service rate-limited us (429); retrying {endpoint[:30]}... in {retry_after}s"
    )
    await _record_delivery(
        sub_key,
        status=status,
        outcome="failed",
        reason=f"rate limited, retry in {retry_after}s",
    )
    if sub_key:
        ctx.retry_targets.append(sub_key)
        ctx.retry_delay = max(ctx.retry_delay, retry_after)
        ctx.retry_reason = ctx.retry_reason or "rate limited (429)"
    else:
        await _finalize_target(
            ctx.job_id,
            sub_key,
            status=status,
            outcome="failed",
            reason="rate limited, inline target cannot be retried",
        )


async def _webpush_failure(
    ctx: _PushPass, sub_key: str, endpoint: str, ex: WebPushException, payload_json: str
) -> None:
    status = ex.response.status_code if ex.response is not None else None
    if status in _DEAD_SUBSCRIPTION_STATUSES:
        await _expire_push_target(ctx, sub_key, status)
    elif status == _RATE_LIMITED:
        await _rate_limited_push_target(ctx, sub_key, endpoint, ex, status)
    elif status == _PAYLOAD_TOO_LARGE:
        logger.error(
            f"Push payload too large ({len(payload_json)} bytes) for {endpoint[:30]}...; not retrying"
        )
        await _finalize_target(
            ctx.job_id,
            sub_key,
            status=status,
            outcome="failed",
            reason="payload too large",
        )
    elif _is_transient_status(status) and sub_key:
        detail = _failure_detail(ex)
        logger.warning(
            f"WebPush transient error (status={status}) from {urlparse(endpoint).hostname or '?'}: {detail}; will retry"
        )
        await _record_delivery(
            sub_key,
            status=status,
            outcome="failed",
            reason=f"{detail[:160]} (retrying)",
        )
        ctx.retry_targets.append(sub_key)
        ctx.retry_reason = ctx.retry_reason or detail
    else:
        detail = _failure_detail(ex)
        logger.error(
            f"WebPush delivery error (status={status}) from {urlparse(endpoint).hostname or '?'}: {detail}"
        )
        await _finalize_target(
            ctx.job_id, sub_key, status=status, outcome="failed", reason=detail
        )


async def _refused_push_target(
    ctx: _PushPass, sub_key: str, endpoint: str, ex: PushEndpointRefusedError
) -> None:
    logger.warning(
        f"Push endpoint refused by the SSRF guard ({urlparse(endpoint).hostname or '?'}): {ex}"
    )
    await _finalize_target(
        ctx.job_id,
        sub_key,
        status=None,
        outcome="failed",
        reason=f"endpoint refused: {ex}",
    )


async def _push_transport_failure(ctx: _PushPass, sub_key: str, ex: Exception) -> None:
    if sub_key:
        logger.warning(
            f"Transport error during push dispatch ({type(ex).__name__}: {ex}); will retry"
        )
        await _record_delivery(
            sub_key,
            status=None,
            outcome="failed",
            reason=f"{type(ex).__name__}: {ex}"[:160],
        )
        ctx.retry_targets.append(sub_key)
        ctx.retry_reason = ctx.retry_reason or f"{type(ex).__name__}: {ex}"
    else:
        logger.error(f"Unexpected error during push dispatch: {ex}")
        await _finalize_target(
            ctx.job_id, sub_key, status=None, outcome="failed", reason=str(ex)
        )


async def _deliver_push_target(ctx: _PushPass, sub_key: str, target: dict) -> None:
    endpoint = target.get("endpoint")
    keys = target.get("keys")
    user_uuid = target.get("user_uuid")
    if not endpoint or not keys:
        return
    if not sub_key and user_uuid:
        sub_key = _subscription_key(user_uuid, endpoint)
    if await _stale_push_target(ctx, sub_key, target, endpoint):
        return
    receipt_id = await _create_push_receipt(ctx, sub_key)
    payload_json = ""
    try:
        payload_json = _build_push_payload(ctx.job_data, ctx.job_id, receipt_id)
        response = await _dispatch_push(ctx, endpoint, keys, payload_json)
        await _handle_push_response(ctx, sub_key, endpoint, response)
    except WebPushException as ex:
        await _webpush_failure(ctx, sub_key, endpoint, ex, payload_json)
    except PushEndpointRefusedError as ex:
        await _refused_push_target(ctx, sub_key, endpoint, ex)
    except Exception as ex:
        await _push_transport_failure(ctx, sub_key, ex)


async def _finish_push_retries(ctx: _PushPass) -> None:
    if ctx.retry_targets:
        if ctx.attempt + 1 >= ctx.max_attempts:
            for sub_key in ctx.retry_targets:
                await _finalize_target(
                    ctx.job_id,
                    sub_key,
                    status=None,
                    outcome="failed",
                    reason=f"giving up after {ctx.attempt + 1} attempt(s): {ctx.retry_reason[:120]}",
                )
            await _dead_letter(
                {**ctx.job_data, "attempt": ctx.attempt + 1},
                ctx.retry_targets,
                ctx.retry_reason or "transient failures exhausted",
            )
        else:
            scheduled = await _schedule_retry(
                ctx.job_data,
                ctx.retry_targets,
                attempt=ctx.attempt + 1,
                delay=ctx.retry_delay,
            )
            if not scheduled:
                for sub_key in ctx.retry_targets:
                    await _finalize_target(
                        ctx.job_id,
                        sub_key,
                        status=None,
                        outcome="failed",
                        reason="retry could not be scheduled",
                    )
                await _dead_letter(
                    {**ctx.job_data, "attempt": ctx.attempt + 1},
                    ctx.retry_targets,
                    "retry could not be scheduled",
                )


async def _process_push_job(job_data: dict[str, Any]) -> None:
    keypair = await get_or_create_keypair()
    targets = await _load_push_targets(job_data)
    job_id = job_data.get("job_id") or ""
    ttl = _receipt_ttl()
    push_ttl = _push_ttl_seconds()
    request_timeout = _push_request_timeout()
    attempt = int(job_data.get("attempt") or 0)
    max_attempts, _base, _ceiling = _retry_policy()
    retry_delay = _backoff_seconds(attempt)
    try:
        vapid = _vapid_signer(keypair)
    except Exception as exc:
        logger.error(
            f"VAPID key unusable, dropping push job {job_id!r}: {exc}", exc_info=True
        )
        for sub_key, _target in targets:
            await _finalize_target(
                job_id,
                sub_key,
                status=None,
                outcome="failed",
                reason=f"VAPID key unusable: {exc}",
            )
        return
    ctx = _PushPass(
        job_data=job_data,
        job_id=job_id,
        keypair=keypair,
        vapid=vapid,
        ttl=ttl,
        push_ttl=push_ttl,
        request_timeout=request_timeout,
        attempt=attempt,
        max_attempts=max_attempts,
        retry_delay=retry_delay,
    )
    logger.debug(f"Processing push job with {len(targets)} targets")
    for sub_key, target in targets:
        await _deliver_push_target(ctx, sub_key, target)
    await _finish_push_retries(ctx)


async def push_worker():
    logger.info("Push worker background task started")
    while True:
        try:
            await _drain_due_retries()
            result = await db.blpop("push_queue", timeout=5)
            if not result:
                continue
            _, job_data = result
            if not job_data:
                continue
            await _process_push_job(job_data)
        except asyncio.CancelledError:
            logger.info("Push worker task received cancellation")
            break
        except Exception as e:
            logger.error(
                f"Push worker encountered an unhandled exception: {e}", exc_info=True
            )
            await asyncio.sleep(10)


__all__ = ["push_worker"]
