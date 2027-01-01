#!/usr/bin/env python3

from functools import wraps
from typing import Any

from fastapi import BackgroundTasks, HTTPException, Request

from api.i18n import _

from ...core.exceptions import HTTPInternalError
from ...infrastructure.logging.logger_factory import get_module_logger

DNS_FILTER_CACHE_TAG = "dns_filter"
DNS_FILTER_LIST_CACHE_TTL = 15

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


async def invalidate_dns_filter_cache_on_write(
    request: Request, background_tasks: BackgroundTasks
) -> None:
    if request.method not in _STATE_CHANGING_METHODS:
        return

    async def _invalidate() -> None:
        try:
            from ...cache.advanced_cache import advanced_cache

            await advanced_cache.invalidate_by_tags([DNS_FILTER_CACHE_TAG])
        except Exception as exc:
            get_module_logger(__name__).warning(
                "dns-filter cache invalidation failed: %s", exc
            )

    background_tasks.add_task(_invalidate)


_OPERATION_SEVERITY: dict[str, str] = {
    "create": "medium",
    "update": "medium",
    "move": "medium",
    "delete": "high",
    "get": "low",
    "list": "low",
}

_RESOURCE_SEVERITY_FLOOR: dict[str, str] = {
    "webauthn_credential": "high",
    "passkey": "high",
    "recovery_seed": "high",
    "recovery_code": "high",
    "emergency_access": "high",
    "ca_backup": "high",
    "ca_restore": "high",
}

_SEVERITY_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _resolve_severity(resource: str, operation: str) -> str:
    op_sev = _OPERATION_SEVERITY.get(operation, "medium")
    resource_key = _resource_to_snake(resource)
    floor_sev = _RESOURCE_SEVERITY_FLOOR.get(resource_key)
    if floor_sev is None:
        return op_sev
    return op_sev if _SEVERITY_RANK[op_sev] >= _SEVERITY_RANK[floor_sev] else floor_sev


def _resource_to_snake(resource: str) -> str:
    return resource.strip().replace(" ", "_").replace("-", "_").lower()


_RESULT_ID_KEYS = (
    ("device_mac", "device_mac"),
    ("zone_id", "zone_id"),
    ("owner", "owner"),
    ("previous_owner", "previous_owner"),
    ("name", "new_name"),
)


def _result_ids(result: Any) -> dict[str, str]:
    found: dict[str, str] = {}
    if not isinstance(result, dict):
        return found
    scopes = [result] + [
        result[k] for k in ("data", "zone") if isinstance(result.get(k), dict)
    ]
    for scope in scopes:
        for src, dst in _RESULT_ID_KEYS:
            value = scope.get(src)
            if dst not in found and isinstance(value, str) and value:
                found[dst] = value
    return found


def crud_endpoint(resource: str, operation: str, audit_log: bool = True):

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            logger = get_module_logger(func.__module__)
            try:
                result = await func(*args, **kwargs)

                if audit_log and not kwargs.get("dry_run"):
                    current_user = kwargs.get("current_user")
                    actor = (
                        current_user.username
                        if current_user and hasattr(current_user, "username")
                        else "system"
                    )
                    logger.info(f"{resource.title()} {operation} by {actor}")

                    try:
                        from ...infrastructure.logging.audit_logger import (
                            audit_logger,
                        )

                        event_type = f"{_resource_to_snake(resource)}_{operation}"
                        target_id = (
                            kwargs.get("zone_id")
                            or kwargs.get("username")
                            or kwargs.get("device_id")
                            or kwargs.get("policy_id")
                        )
                        details: dict[str, Any] = {
                            "resource": resource,
                            "operation": operation,
                        }
                        if target_id is not None:
                            details["target_id"] = str(target_id)
                        for id_key, detail_key in (
                            ("zone_id", "zone_id"),
                            ("device_id", "device_id"),
                            ("mac", "device_mac"),
                            ("username", "target_username"),
                            ("target_zone_id", "target_zone_id"),
                        ):
                            if kwargs.get(id_key) is not None:
                                details[detail_key] = str(kwargs[id_key])
                        for key, value in _result_ids(result).items():
                            if key == "new_name" and operation != "rename":
                                continue
                            details.setdefault(key, value)
                        await audit_logger.log_security_event(
                            event_type=event_type,
                            username=actor,
                            details=details,
                            severity=_resolve_severity(resource, operation),
                        )
                    except Exception as audit_err:
                        logger.warning(
                            "crud_endpoint: audit emission failed for %s/%s: %s",
                            resource,
                            operation,
                            audit_err,
                        )

                return result

            except HTTPException:
                raise
            except Exception as e:
                logger.error(f"Error {operation} {resource}: {e}", exc_info=True)
                raise HTTPInternalError(
                    detail=_("Failed to %(operation)s %(resource)s")
                    % {"operation": operation, "resource": resource}
                ) from e

        return wrapper

    return decorator


def standard_response(
    data: Any | None = None, message: str = "Success", **extra
) -> dict:
    response = {"success": True, "message": message}
    if data is not None:
        response["data"] = data
    response.update(extra)
    return response


__all__ = [
    "DNS_FILTER_CACHE_TAG",
    "DNS_FILTER_LIST_CACHE_TTL",
    "crud_endpoint",
    "invalidate_dns_filter_cache_on_write",
    "standard_response",
]
