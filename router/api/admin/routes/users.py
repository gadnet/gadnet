#!/usr/bin/env python3

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    status,
)
from pydantic import BaseModel, Field

from api.admin.models.responses import MemberCertificateResponse
from api.i18n import _

from ...auth.credentials import credential_manager
from ...auth.dependencies import (
    require_admin,
    require_roles,
    verify_csrf_token_state_changing,
)
from ...auth.models import User
from ...auth.roles.store import (
    normalise_slugs,
    policy_roles_per_user_max,
    role_store,
    schedule_dns_reapply,
)
from ...auth.security_lock import account_lock
from ...auth.session import session_manager
from ...auth.user_authenticator import user_authenticator
from ...core.database import db
from ...core.db_utils.constants import TTL_DEVICE_BINDING
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...infrastructure.notifications.dispatch import notify_admin_alert
from .._etag import apply_etag_headers, make_etag, maybe_304
from ..models.requests import UserCreateRequest, UserUpdateRequest
from ..models.responses import (
    UserActionResponse,
    UserDetailResponse,
    UsersListResponse,
    UserStatsResponse,
)

_TYPED_HTTP_ERRORS = (HTTPInternalError, HTTPNotFoundError, HTTPValidationError)

logger = get_module_logger(__name__)

users_router = APIRouter(
    tags=["Users"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

ALLOWED_ROLES = ["user", "admin", "operator", "viewer"]


async def _issue_enrol_link(username: str, issued_by: str) -> dict | None:
    from ...auth.services import member_enrolment

    try:
        token, expires_at = await member_enrolment.issue(username, issued_by)
    except member_enrolment.EnrolmentRefused:
        return None
    return {
        "enrol_url": member_enrolment.enrol_url(token),
        "enrol_guided_url": member_enrolment.guided_enrol_url(token),
        "enrol_expires_at": expires_at.isoformat(),
    }


async def _end_portal_sessions(
    username: str, reason: str, *, strict: bool = False
) -> int:
    from ...auth.user_context.auth import user_context_authenticator

    browser_error = None
    try:
        from ...browser import store as browser_store

        await browser_store.revoke_all_for_user(username, reason=reason, strict=strict)
    except Exception as exc:  # noqa: BLE001
        browser_error = exc
        logger.error("browser session sweep failed for %s: %s", username, exc)

    try:
        ended = await user_context_authenticator.terminate_user_sessions(
            username, reason, strict=strict
        )
    except Exception as exc:
        if strict:
            raise
        logger.error("portal session sweep failed for %s: %s", username, exc)
        return 0
    if strict and browser_error is not None:
        raise RuntimeError(
            "Paired browser access withdrawal was not confirmed"
        ) from browser_error
    return ended


async def _unbind_admin_certificates(username: str) -> int:
    removed = 0
    try:
        from ...wp_agent.plugin_host import withdraw_sessions_for_user

        await withdraw_sessions_for_user(username)
    except Exception as exc:  # noqa: BLE001
        logger.error("plugin session withdrawal failed for %s: %s", username, exc)
    try:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        cursor = 0
        while True:
            bindings, cursor = await cert_ip_binding_manager.get_all_bindings(
                limit=100, cursor=cursor
            )
            for binding in bindings:
                if binding.username != username:
                    continue
                if await cert_ip_binding_manager.unbind(binding.certificate_serial):
                    removed += 1
            if cursor == 0:
                break
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "certificate binding sweep failed for %s after %d: %s",
            username,
            removed,
            exc,
        )
    try:
        from ...auth.services.admin_wifi_device import revoke_for_user

        await revoke_for_user(username)
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "admin device certificate revocation failed for %s: %s", username, exc
        )
    return removed


async def _withdraw_ssh(username: str, reason: str) -> None:
    try:
        from ..ssh.service import withdraw_for_user

        await withdraw_for_user(username, reason)
    except Exception as exc:  # noqa: BLE001
        logger.error("SSH withdrawal failed for %s: %s", username, exc)


async def _revoke_member_certificates(
    username: str, actor: str, *, strict: bool = False
) -> None:
    from ...browser import member_cert

    try:
        if strict:
            await member_cert.revoke_member_certificates(username, actor, strict=True)
        else:
            await member_cert.revoke_member_certificates(username, actor)
    except Exception as exc:  # noqa: BLE001
        logger.error("member certificate sweep failed for %s: %s", username, exc)
        if strict:
            raise HTTPInternalError(
                detail=_("Could not revoke member certificates")
            ) from exc


async def _revoke_enrol_link(user_data: dict, *, strict: bool = False) -> None:
    from ...auth.services import member_enrolment

    try:
        await member_enrolment.revoke_for_user(
            user_data.get("uuid") or user_data.get("username") or "", strict=strict
        )
    except Exception as exc:
        if strict:
            raise
        logger.error(
            "enrolment link revocation failed for %s: %s",
            user_data.get("username"),
            exc,
        )


async def _purge_user_dns(username: str, actor: str) -> dict[str, int]:
    counts = {"policy_assignments": 0, "list_assignments": 0, "exceptions": 0}
    try:
        from ...core.database_keys import DatabaseKeys
        from ...network.dns_filter.category_manager import category_manager

        for a in await category_manager.list_policy_assignments():
            if a.scope.value == "user" and a.username == username:
                await db.delete(DatabaseKeys.dns_policy_assignment_key(a.assignment_id))
                counts["policy_assignments"] += 1
            elif username in (a.excluded_usernames or []):
                a.excluded_usernames = [
                    u for u in a.excluded_usernames if u != username
                ]
                await category_manager._save_assignment(a)
                counts["exceptions"] += 1
    except Exception as exc:  # noqa: BLE001
        logger.error("policy assignment purge failed for %s: %s", username, exc)
    try:
        from ...network.ai_access.planner import MANAGED_BY as AI_MANAGED_BY
        from ...network.dns_filter.creator_lists import MANAGED_BY as CREATORS_BY
        from ...network.dns_filter.manager import dns_filter_manager as mgr

        for a in await mgr.get_assignments_for_user(username):
            named = await mgr.get_custom_list(a.list_id) if a.list_id else None
            if (
                named is not None
                and named.created_by == CREATORS_BY
                and a.created_by == CREATORS_BY
            ):
                await mgr.delete_custom_list(named.list_id)
            elif a.created_by != AI_MANAGED_BY:
                await mgr.delete_assignment(a.assignment_id)
            counts["list_assignments"] += 1
    except Exception as exc:  # noqa: BLE001
        logger.error("list assignment purge failed for %s: %s", username, exc)
    from ...network.ai_access.service import forget_target

    counts["ai_rules"] = await forget_target("user", username, actor)
    from ...network.internet_access import service as internet_access

    counts["internet_rules"] = await internet_access.forget_target(
        "user", username, actor
    )
    return counts


async def _apply_browser_only_role_default(
    username: str, old_slugs: list[str], new_slugs: list[str]
) -> int:
    try:
        was = bool(
            old_slugs
            and (await role_store.defaults_for(old_slugs)).browser_only_default
        )
        now = bool(
            new_slugs
            and (await role_store.defaults_for(new_slugs)).browser_only_default
        )
        if was or not now:
            return 0
        from ...devices import device_ownership_manager
        from .devices import _apply_browser_only_owner_default

        macs = await device_ownership_manager.get_user_devices(username)
        for mac in macs:
            try:
                await _apply_browser_only_owner_default(mac, username)
            except Exception as exc:  # noqa: BLE001
                logger.error("browser-only default for %s failed: %s", mac, exc)
        return len(macs)
    except Exception as exc:  # noqa: BLE001
        logger.error("browser-only role default for %s failed: %s", username, exc)
        return 0


async def _validated_policy_roles(raw: list[str]) -> list[str]:
    slugs = normalise_slugs(raw)
    cap = policy_roles_per_user_max()
    if len(slugs) > cap:
        raise HTTPValidationError(
            detail=_("A user may hold at most %(max)d roles") % {"max": cap}
        )
    unknown = await role_store.unknown_slugs(slugs)
    if unknown:
        raise HTTPValidationError(
            detail=_("Unknown role(s): %(roles)s") % {"roles": ", ".join(unknown)}
        )
    return slugs


USERNAME_PATH = Path(
    ..., min_length=3, max_length=50, pattern=r"^[a-zA-Z][a-zA-Z0-9_-]*$"
)


async def _invalidate_cache():
    from ...auth.dependencies import invalidate_user_lookup_memo
    from ...cache.advanced_cache import advanced_cache

    invalidate_user_lookup_memo()

    try:
        await advanced_cache.invalidate_by_tags(["users"])
    except Exception as e:
        get_module_logger(__name__).warning(f"Cache invalidation error: {e}")


_USER_ACTION_LIMITS = {
    "create": (5, 60),
    "delete": (5, 60),
    "passkey_reset": (3, 3600),
    "unlock": (10, 60),
    "force_logout": (10, 60),
    "enrol_link": (10, 3600),
    "member_cert": (10, 3600),
}


async def _enforce_user_action_rate_limit(action: str, username: str) -> None:
    max_requests, window_seconds = _USER_ACTION_LIMITS[action]
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:user_{action}:{username}",
        max_requests=max_requests,
        window_seconds=window_seconds,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before performing another %(action)s action."
            )
            % {"remaining": remaining, "action": action.replace("_", " ")},
        )


async def _fetch_all_users_batch(
    *, include_credential_counts: bool = True
) -> list[dict]:
    user_keys = await db.keys("users:*")
    filtered_keys = [
        k for k in user_keys if "username_index" not in k and "email_index" not in k
    ]
    if not filtered_keys:
        return []

    pipe = db.pipeline()
    for key in filtered_keys:
        pipe.get(key)
    user_results = await pipe.execute()

    valid_users = []
    for u in user_results:
        if u and isinstance(u, dict):
            valid_users.append(u)

    if not valid_users or not include_credential_counts:
        return valid_users

    pipe = db.pipeline()
    for u in valid_users:
        pipe.get(f"user_webauthn_creds:{u.get('uuid', '')}")
    creds_results = await pipe.execute()

    for u, creds in zip(valid_users, creds_results):
        u["credential_count"] = len(creds) if isinstance(creds, list) else 0

    return valid_users


async def _get_all_users_cached() -> list[dict]:
    from ...cache.advanced_cache import advanced_cache
    from ...core.config import _get_system_value

    async def _compute_users():
        users = await _fetch_all_users_batch()
        return users or None

    result = await advanced_cache.get_or_compute(
        key="cache:admin:users:list_raw",
        compute_fn=_compute_users,
        ttl=int(_get_system_value("ADMIN_USERS_LIST_CACHE_TTL_SEC", 30, int)),
        tags=["users", "list"],
        encrypt=True,
        stale_grace_sec=int(
            _get_system_value("ADMIN_USERS_LIST_STALE_GRACE_SEC", 120, int)
        ),
    )
    return result if isinstance(result, list) else []


@users_router.get(
    "/users",
    response_model=UsersListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List users with optional pagination, search, and filtering",
)
async def list_users(
    request: Request,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str | None = Query(None, max_length=100),
    filter_role: str | None = Query(None),
    filter_status: str | None = Query(None, pattern=r"^(active|inactive)$"),
):
    try:
        users = await _get_all_users_cached()
        if search:
            search_lower = search.lower()
            users = [
                u
                for u in users
                if search_lower in (u.get("username") or "").lower()
                or search_lower in (u.get("full_name") or "").lower()
            ]

        if filter_role:
            users = [u for u in users if filter_role in u.get("roles", ["user"])]

        if filter_status:
            is_active = filter_status == "active"
            users = [u for u in users if u.get("is_active", True) == is_active]

        total = len(users)

        ordered_users = sorted(users, key=lambda user: user.get("username") or "")
        paginated = [
            {
                "username": user.get("username"),
                "display_name": user.get("full_name"),
                "roles": user.get("roles", ["user"]),
                "policy_roles": normalise_slugs(user.get("policy_roles") or []),
                "is_active": user.get("is_active", True),
                "credential_count": user.get("credential_count", 0),
                "created_at": user.get("created_at"),
                "last_login": user.get("last_login"),
            }
            for user in ordered_users[offset : offset + limit]
        ]

        payload = {
            "users": paginated,
            "total": total,
            "has_more": (offset + limit) < total,
        }

        etag = make_etag(payload)
        if (not_modified := maybe_304(request, etag)) is not None:
            return not_modified
        apply_etag_headers(response, etag)
        return payload

    except Exception as e:
        logger.exception("Error listing users: %s", e)
        raise HTTPInternalError(detail=_("Failed to list users")) from e


@users_router.get(
    "/users/stats",
    response_model=UserStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get user statistics",
)
async def get_user_stats(
    request: Request,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        from ...cache.advanced_cache import advanced_cache

        async def _compute_stats():
            all_users = await _get_all_users_cached()

            total = len(all_users)
            active = sum(1 for u in all_users if u.get("is_active", True))
            admin_count = sum(1 for u in all_users if "admin" in u.get("roles", []))

            return {
                "total_users": total,
                "active_users": active,
                "admin_count": admin_count,
            }

        payload = await advanced_cache.get_or_compute(
            key="cache:admin:users:stats",
            compute_fn=_compute_stats,
            ttl=60,
            tags=["users", "stats"],
        )

        etag = make_etag(payload)
        if (not_modified := maybe_304(request, etag)) is not None:
            return not_modified
        apply_etag_headers(response, etag)
        return payload

    except Exception as e:
        logger.exception("Error getting user stats: %s", e)
        raise HTTPInternalError(detail=_("Failed to get statistics")) from e


@users_router.post(
    "/users",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new user with certificate-consistent data",
)
async def create_user(
    request: UserCreateRequest, current_user: User = Depends(require_roles(["admin"]))
):
    async with account_lock(request.username):
        await _enforce_user_action_rate_limit("create", current_user.username)
        try:
            for role in request.roles:
                if role not in ALLOWED_ROLES:
                    raise HTTPValidationError(
                        detail=_("Invalid role: %(role)s. Allowed: %(ALLOWED_ROLES)s")
                        % {"role": role, "ALLOWED_ROLES": ALLOWED_ROLES},
                    )

            policy_roles = await _validated_policy_roles(request.policy_roles)

            user_data = _new_passkey_user_record(request, policy_roles)
            user_uuid = user_data["uuid"]

            success, error = await db.create_user_atomic(
                user_uuid=user_uuid,
                username=request.username,
                email=user_data["email"],
                user_data=user_data,
            )

            if not success:
                raise HTTPValidationError(detail=error)

            if policy_roles:
                await role_store.sync_user_roles(request.username, [], policy_roles)

            await _invalidate_cache()

            logger.info(
                "User '%s' created by %s", request.username, current_user.username
            )

            await audit_logger.log_security_event(
                event_type="user_created",
                username=current_user.username,
                details={
                    "target_username": request.username,
                    "target_uuid": user_uuid,
                    "roles": request.roles,
                    "policy_roles": policy_roles,
                },
                severity="medium",
            )
            await notify_admin_alert(
                "user_changed",
                event_key=f"created:{request.username}",
                title="Account created",
                body=f"{current_user.username} created the account {request.username}.",
                severity="low",
                cooldown_seconds=60,
                url="/admin/users",
            )

            enrol = await _issue_enrol_link(request.username, current_user.username)

            return {
                "success": True,
                "message": _("User '%(username)s' created")
                % {"username": request.username},
                "setup_url": enrol["enrol_url"] if enrol else None,
                **(enrol or {}),
                "user": {
                    "username": request.username,
                    "display_name": user_data["full_name"],
                    "roles": request.roles,
                    "policy_roles": policy_roles,
                    "is_active": True,
                    "credential_count": 0,
                },
            }

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            logger.exception("Error creating user: %s", e)
            raise HTTPInternalError(
                detail=_(
                    "Could not create the user. Retry in a moment, or check the system logs."
                ),
            ) from e


def _new_passkey_user_record(
    request: UserCreateRequest, policy_roles: list[str]
) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    return {
        "uuid": str(uuid.uuid4()),
        "username": request.username,
        "full_name": request.display_name or request.username,
        "email": f"{request.username}@gadnet.local",
        "hashed_password": "",
        "roles": request.roles,
        "policy_roles": policy_roles,
        "is_active": True,
        "auth_method": "webauthn",
        "two_fa_method": "passkey",
        "two_fa_required": True,
        "mobile_devices": [],
        "registered_devices": [],
        "created_at": now,
        "updated_at": now,
    }


async def _has_other_active_admin(username: str) -> bool:
    return any(
        user.get("username") != username
        and user.get("is_active", True)
        and "admin" in (user.get("roles") or [])
        for user in await _fetch_all_users_batch()
    )


async def _validate_user_role_change(
    username: str, actor: str, old_roles: list[str], new_roles: list[str]
) -> None:
    for role in new_roles:
        if role not in ALLOWED_ROLES:
            raise HTTPValidationError(
                detail=_("Invalid role: %(role)s. Allowed: %(ALLOWED_ROLES)s")
                % {"role": role, "ALLOWED_ROLES": ALLOWED_ROLES},
            )
    removing_admin_role = "admin" in old_roles and "admin" not in new_roles
    if removing_admin_role:
        if username == actor:
            raise HTTPValidationError(
                detail=_("Cannot remove admin role from your own account"),
            )
        if username == "admin":
            raise HTTPValidationError(
                detail=_("Cannot remove admin role from built-in admin account"),
            )
        if not await _has_other_active_admin(username):
            raise HTTPValidationError(
                detail=_(
                    "Cannot remove admin role: at least one active admin must remain",
                ),
            )


async def _audit_user_privilege_change(
    username: str,
    actor: str,
    user_uuid: str | None,
    old_roles: list[str],
    new_roles: list[str],
) -> None:
    try:
        revoked_count = await session_manager.revoke_all_user_sessions(username)
    except Exception as revoke_err:
        logger.error(
            "Failed to revoke sessions for %s after role change: %s",
            username,
            revoke_err,
        )
        revoked_count = 0
    bindings_removed = 0
    if "admin" in old_roles and "admin" not in (new_roles or []):
        bindings_removed = await _unbind_admin_certificates(username)
        await _withdraw_ssh(username, "admin role removed")
        from ...auth.services.member_enrolment import (
            revoke_admin_device_link,
        )

        await revoke_admin_device_link(username)
    await audit_logger.log_security_event(
        event_type="user_role_changed",
        username=actor,
        details={
            "target_username": username,
            "target_uuid": user_uuid,
            "previous_roles": old_roles,
            "new_roles": new_roles,
            "sessions_revoked": revoked_count,
            "certificate_bindings_removed": bindings_removed,
        },
        severity="high",
    )


async def _sync_updated_policy_roles(
    username: str, old_roles: list[str], new_roles: list[str] | None
) -> bool:
    if new_roles is None or set(old_roles) == set(new_roles):
        return False
    await role_store.sync_user_roles(username, old_roles, new_roles)
    await _apply_browser_only_role_default(username, old_roles, new_roles)
    schedule_dns_reapply(f"policy-roles:{username}")
    return True


@users_router.patch(
    "/users/{username}",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update user details",
)
async def update_user(
    request: UserUpdateRequest,
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    async with account_lock(username):
        try:
            user_data = await db.get_user_by_username(username)
            if not user_data:
                raise HTTPNotFoundError(detail=_("User not found"))

            old_roles = list(user_data.get("roles", []) or [])
            old_policy_roles = normalise_slugs(user_data.get("policy_roles") or [])
            new_policy_roles: list[str] | None = None

            if request.display_name is not None:
                user_data["full_name"] = request.display_name or username

            if request.policy_roles is not None:
                new_policy_roles = await _validated_policy_roles(request.policy_roles)
                user_data["policy_roles"] = new_policy_roles

            if request.roles is not None:
                await _validate_user_role_change(
                    username, current_user.username, old_roles, request.roles
                )
                user_data["roles"] = request.roles

            user_data["updated_at"] = datetime.now(UTC).isoformat()

            await db.set(
                f"users:{user_data['uuid']}", user_data, expire=TTL_DEVICE_BINDING
            )

            policy_roles_changed = await _sync_updated_policy_roles(
                username, old_policy_roles, new_policy_roles
            )

            await _invalidate_cache()

            logger.info("User '%s' updated by %s", username, current_user.username)

            roles_changed = request.roles is not None and set(old_roles) != set(
                request.roles
            )
            if request.roles is not None and roles_changed:
                await _audit_user_privilege_change(
                    username,
                    current_user.username,
                    user_data.get("uuid"),
                    old_roles,
                    request.roles,
                )
            if policy_roles_changed:
                await audit_logger.log_security_event(
                    event_type="user_policy_roles_changed",
                    username=current_user.username,
                    details={
                        "target_username": username,
                        "target_uuid": user_data.get("uuid"),
                        "previous_policy_roles": old_policy_roles,
                        "new_policy_roles": new_policy_roles,
                    },
                    severity="medium",
                )
            if not roles_changed and not policy_roles_changed:
                await audit_logger.log_security_event(
                    event_type="user_updated",
                    username=current_user.username,
                    details={
                        "target_username": username,
                        "target_uuid": user_data.get("uuid"),
                        "display_name_changed": request.display_name is not None,
                        "roles": request.roles,
                    },
                    severity="low",
                )

            return {"success": True, "message": _("User updated")}

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            logger.exception("Error updating user: %s", e)
            raise HTTPInternalError(
                detail=_(
                    "Could not update the user. Refresh the user list, then retry."
                ),
            ) from e


@users_router.post(
    "/users/{username}/disable",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Disable a user account",
)
async def disable_user(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    async with account_lock(username):
        try:
            if username == "admin":
                raise HTTPValidationError(detail=_("Cannot disable admin user"))

            if username == current_user.username:
                raise HTTPValidationError(
                    detail=_("Cannot disable your own account"),
                )

            user_data = await db.get_user_by_username(username)
            if not user_data:
                raise HTTPNotFoundError(detail=_("User not found"))

            user_data["is_active"] = False
            user_data["updated_at"] = datetime.now(UTC).isoformat()

            await db.set(f"users:{user_data['uuid']}", user_data)
            await _revoke_enrol_link(user_data)
            await _end_portal_sessions(username, "Account disabled")
            await _unbind_admin_certificates(username)
            await _withdraw_ssh(username, "account disabled")
            await _revoke_member_certificates(username, current_user.username)

            await _invalidate_cache()

            try:
                revoked_count = await session_manager.revoke_all_user_sessions(username)
            except Exception as revoke_err:
                logger.error(
                    "Failed to revoke sessions on disable for %s: %s",
                    username,
                    revoke_err,
                )
                revoked_count = 0

            logger.warning("User '%s' disabled by %s", username, current_user.username)

            await audit_logger.log_security_event(
                event_type="user_disabled",
                username=current_user.username,
                details={
                    "target_username": username,
                    "target_uuid": user_data.get("uuid"),
                    "sessions_revoked": revoked_count,
                },
                severity="high",
            )
            await notify_admin_alert(
                "user_changed",
                event_key=f"disabled:{username}",
                title="Account disabled",
                body=f"{current_user.username} disabled the account {username}.",
                severity="low",
                cooldown_seconds=60,
                url="/admin/users",
            )

            return {
                "success": True,
                "message": _("User '%(username)s' disabled") % {"username": username},
            }

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            logger.exception("Error disabling user: %s", e)
            raise HTTPInternalError(
                detail=_(
                    "Could not disable the user. Confirm the account still exists and retry."
                ),
            ) from e


@users_router.post(
    "/users/{username}/enable",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Re-enable a disabled user account",
)
async def enable_user(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    async with account_lock(username):
        try:
            user_data = await db.get_user_by_username(username)
            if not user_data:
                raise HTTPNotFoundError(detail=_("User not found"))

            user_data["is_active"] = True
            user_data["updated_at"] = datetime.now(UTC).isoformat()

            await db.set(f"users:{user_data['uuid']}", user_data)

            await _invalidate_cache()

            logger.info("User '%s' enabled by %s", username, current_user.username)

            await audit_logger.log_security_event(
                event_type="user_enabled",
                username=current_user.username,
                details={
                    "target_username": username,
                    "target_uuid": user_data.get("uuid"),
                },
                severity="medium",
            )

            return {
                "success": True,
                "message": _("User '%(username)s' enabled") % {"username": username},
            }

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            logger.exception("Error enabling user: %s", e)
            raise HTTPInternalError(
                detail=_(
                    "Could not re-enable the user. Refresh the user list and retry."
                ),
            ) from e


def _reject_protected_target(username: str, current_user: User) -> None:
    if username == "admin":
        raise HTTPValidationError(
            detail=_("Cannot perform this action on the built-in admin account"),
        )
    if username == current_user.username:
        raise HTTPValidationError(
            detail=_("Cannot perform this action on your own account"),
        )


@users_router.delete(
    "/users/{username}",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Permanently delete a user (GDPR erasure)",
)
async def delete_user(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    async with account_lock(username):
        await _enforce_user_action_rate_limit("delete", current_user.username)
        _reject_protected_target(username, current_user)
        try:
            user_data = await db.get_user_by_username(username)
            if not user_data:
                raise HTTPNotFoundError(detail=_("User not found"))

            user_uuid = user_data.get("uuid", "")

            if "admin" in (user_data.get("roles") or []):
                if not await _has_other_active_admin(username):
                    raise HTTPValidationError(
                        detail=_(
                            "Cannot delete user: at least one active admin must remain",
                        ),
                    )

            await _revoke_enrol_link(user_data, strict=True)
            credentials_wiped = await credential_manager.wipe_user_credentials(username)

            sessions_revoked = await session_manager.revoke_all_user_sessions(
                username, strict=True
            )
            await _end_portal_sessions(username, "Account deleted", strict=True)

            await _release_deleted_user_devices(username, current_user.username)

            deleted = await db.delete_user_with_indexes(user_uuid)
            if not deleted:
                raise HTTPInternalError(detail=_("Could not delete the user record"))
            await _unbind_admin_certificates(username)
            await _withdraw_ssh(username, "account deleted")
            await _revoke_member_certificates(
                username, current_user.username, strict=True
            )
            await _purge_browser_user_data(username)

            try:
                await role_store.forget_user(
                    username, user_data.get("policy_roles") or []
                )
            except Exception as role_err:
                logger.error(
                    "role membership cleanup failed for %s: %s", username, role_err
                )
            await _purge_user_dns(username, current_user.username)
            schedule_dns_reapply(f"user-deleted:{username}")

            await _invalidate_cache()

            logger.warning(
                "User '%s' DELETED by %s (creds=%d, sessions=%d)",
                username,
                current_user.username,
                credentials_wiped,
                sessions_revoked,
            )

            await audit_logger.log_security_event(
                event_type="user_deleted",
                username=current_user.username,
                details={
                    "target_username": username,
                    "target_uuid": user_uuid,
                    "credentials_wiped": credentials_wiped,
                    "sessions_revoked": sessions_revoked,
                },
                severity="high",
            )
            await notify_admin_alert(
                "user_changed",
                event_key=f"deleted:{username}",
                title="Account deleted",
                body=f"{current_user.username} deleted the account {username}.",
                severity="low",
                cooldown_seconds=60,
                url="/admin/users",
            )

            return {
                "success": True,
                "message": _("User '%(username)s' deleted") % {"username": username},
            }

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            logger.exception("Error deleting user: %s", e)
            raise HTTPInternalError(
                detail=_("Could not delete the user. Check the system logs and retry."),
            ) from e


async def _purge_browser_user_data(username: str) -> None:
    try:
        from ...browser import store as browser_store

        await browser_store.delete_vault(username)
    except Exception as exc:  # noqa: BLE001
        logger.error("browser vault erase failed for %s: %s", username, exc)
    try:
        from ...browser import block_stats

        await block_stats.erase(username)
    except Exception as exc:  # noqa: BLE001
        logger.error("block stats erase failed for %s: %s", username, exc)
    try:
        from ...browser import devtools as browser_devtools

        await browser_devtools.erase(username)
    except Exception as exc:  # noqa: BLE001
        logger.error("devtools setting erase failed for %s: %s", username, exc)
    try:
        from ...browser import call_state

        await call_state.forget_person(username)
    except Exception as exc:  # noqa: BLE001
        logger.error("call state erase failed for %s: %s", username, exc)


async def _release_deleted_user_devices(username: str, actor: str) -> None:
    try:
        from ...devices import device_ownership_manager

        await device_ownership_manager.release_all_for_user(username, actor)
    except Exception as own_err:  # noqa: BLE001
        logger.error("device ownership cleanup failed for %s: %s", username, own_err)


@users_router.post(
    "/users/{username}/reset-passkey",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Wipe all WebAuthn credentials and issue a new setup URL",
)
async def reset_user_passkey(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    async with account_lock(username):
        await _enforce_user_action_rate_limit("passkey_reset", current_user.username)
        _reject_protected_target(username, current_user)
        try:
            user_data = await db.get_user_by_username(username)
            if not user_data:
                raise HTTPNotFoundError(detail=_("User not found"))

            try:
                await _revoke_enrol_link(user_data, strict=True)
                credentials_wiped = await credential_manager.wipe_user_credentials(
                    username
                )
            except Exception as cred_err:
                logger.error(
                    "wipe_user_credentials failed for %s: %s", username, cred_err
                )
                raise HTTPInternalError(
                    detail=_("Could not wipe credentials"),
                ) from cred_err

            sessions_revoked = await session_manager.revoke_all_user_sessions(
                username, strict=True
            )

            await _end_portal_sessions(username, "Passkey reset", strict=True)
            await _revoke_member_certificates(
                username, current_user.username, strict=True
            )
            enrol = await _issue_enrol_link(username, current_user.username)

            logger.warning(
                "Passkey reset for '%s' by %s (creds=%d, sessions=%d)",
                username,
                current_user.username,
                credentials_wiped,
                sessions_revoked,
            )

            await audit_logger.log_security_event(
                event_type="user_passkey_reset",
                username=current_user.username,
                details={
                    "target_username": username,
                    "target_uuid": user_data.get("uuid"),
                    "credentials_wiped": credentials_wiped,
                    "sessions_revoked": sessions_revoked,
                },
                severity="high",
            )

            return {
                "success": True,
                "message": _("Passkey reset for '%(username)s'")
                % {"username": username},
                "setup_url": enrol["enrol_url"] if enrol else None,
                **(enrol or {}),
            }

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            logger.exception("Error resetting passkey for %s: %s", username, e)
            raise HTTPInternalError(
                detail=_(
                    "Could not reset the passkey. Check the system logs and retry."
                ),
            ) from e


@users_router.post(
    "/users/{username}/enrol-link",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Issue a new one-time passkey enrolment link for a household member",
)
async def issue_enrol_link(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    async with account_lock(username):
        await _enforce_user_action_rate_limit("enrol_link", current_user.username)
        user_data = await db.get_user_by_username(username)
        if not user_data:
            raise HTTPNotFoundError(detail=_("User not found"))
        enrol = await _issue_enrol_link(username, current_user.username)
        if not enrol:
            raise HTTPValidationError(
                detail=_(
                    "No enrolment link for this account: it is an administrator or disabled."
                )
            )
        await audit_logger.log_security_event(
            event_type="member_enrol_link_issued",
            username=current_user.username,
            details={
                "target_username": username,
                "expires_at": enrol["enrol_expires_at"],
            },
            severity="medium",
        )
        return {
            "success": True,
            "message": _("Enrolment link issued for '%(username)s'")
            % {"username": username},
            "setup_url": enrol["enrol_url"],
            **enrol,
        }


class MemberCertificateRequest(BaseModel):

    pin: str = Field(..., min_length=1, max_length=12)


@users_router.post(
    "/users/{username}/member-certificate",
    responses=WRITE_RESPONSES | {200: {"model": MemberCertificateResponse}},
    status_code=status.HTTP_200_OK,
    summary="Issue a certificate + PIN sign-in for a household member's GADNET Browser",
)
async def issue_member_certificate(
    body: MemberCertificateRequest,
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    from fastapi.responses import JSONResponse

    from ...browser import member_cert
    from ...core.exceptions import HTTPConflictError

    await _enforce_user_action_rate_limit("member_cert", current_user.username)
    if not member_cert.valid_pin(body.pin):
        raise HTTPValidationError(
            detail=_("The PIN must be %(min)s to %(max)s digits.")
            % {"min": member_cert.pin_min_length(), "max": member_cert.pin_max_length()}
        )
    user_data = await db.get_user_by_username(username)
    if not user_data:
        raise HTTPNotFoundError(detail=_("User not found"))
    if not user_data.get("is_active", True):
        raise HTTPConflictError(
            detail=_("A disabled account cannot get a certificate.")
        )
    if "admin" in (user_data.get("roles") or []):
        raise HTTPValidationError(
            detail=_(
                "Administrators sign in with their own passkey or certificate, not a member certificate."
            )
        )
    try:
        issued = await member_cert.issue_member_certificate(
            username, body.pin, actor=current_user.username
        )
    except member_cert.MemberCertificateRefused as exc:
        if exc.code == "user_not_found":
            raise HTTPNotFoundError(detail=_("User not found")) from exc
        if exc.code == "user_disabled":
            raise HTTPConflictError(
                detail=_("A disabled account cannot get a certificate.")
            ) from exc
        if exc.code in ("admin_account", "invalid_pin"):
            raise HTTPValidationError(
                detail=_("This account cannot get a member certificate.")
            ) from exc
        raise HTTPInternalError(
            detail=_(
                "The certificate authority refused the certificate. Check the system logs."
            )
        ) from exc

    await audit_logger.log_security_event(
        event_type="member_certificate_issued",
        username=current_user.username,
        details={
            "target_username": username,
            "serial": issued["serial"][:16],
            "expires_at": issued["expires_at"],
        },
        severity="medium",
    )
    return JSONResponse(
        content={
            "success": True,
            "p12_b64": issued["p12_b64"],
            "passphrase": issued["passphrase"],
            "filename": issued["filename"],
            "expires_at": issued["expires_at"],
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@users_router.post(
    "/users/{username}/unlock",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Clear the failed-login counter for a locked-out user",
)
async def unlock_user_account(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_user_action_rate_limit("unlock", current_user.username)
    try:
        user_data = await db.get_user_by_username(username)
        if not user_data:
            raise HTTPNotFoundError(detail=_("User not found"))

        unlocked = await user_authenticator.unlock_account(
            username, current_user.username
        )
        if not unlocked:
            raise HTTPInternalError(detail=_("Could not unlock the account"))

        logger.info("Account '%s' unlocked by %s", username, current_user.username)

        return {
            "success": True,
            "message": _("Account '%(username)s' unlocked") % {"username": username},
        }

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        logger.exception("Error unlocking %s: %s", username, e)
        raise HTTPInternalError(
            detail=_("Could not unlock the account. Refresh the user list and retry."),
        ) from e


@users_router.post(
    "/users/{username}/sessions/invalidate",
    response_model=UserActionResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Revoke every active session for the target user",
)
async def force_logout_user(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_user_action_rate_limit("force_logout", current_user.username)
    _reject_protected_target(username, current_user)
    try:
        user_data = await db.get_user_by_username(username)
        if not user_data:
            raise HTTPNotFoundError(detail=_("User not found"))

        try:
            sessions_revoked = await session_manager.revoke_all_user_sessions(username)
        except Exception as sess_err:
            logger.error(
                "revoke_all_user_sessions failed for %s: %s", username, sess_err
            )
            raise HTTPInternalError(
                detail=_("Could not revoke sessions"),
            ) from sess_err

        logger.warning(
            "Force logout: %d session(s) revoked for '%s' by %s",
            sessions_revoked,
            username,
            current_user.username,
        )

        await audit_logger.log_security_event(
            event_type="user_force_logout",
            username=current_user.username,
            details={
                "target_username": username,
                "target_uuid": user_data.get("uuid"),
                "sessions_revoked": sessions_revoked,
            },
            severity="high",
        )

        return {
            "success": True,
            "message": (
                _(
                    "Force logout: %(sessions_revoked)s session(s) revoked for '%(username)s'"
                )
                % {"sessions_revoked": sessions_revoked, "username": username}
            ),
        }

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        logger.exception("Error in force_logout for %s: %s", username, e)
        raise HTTPInternalError(
            detail=_("Could not force logout. Refresh the user list and retry."),
        ) from e


@users_router.get(
    "/users/{username}",
    response_model=UserDetailResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "User not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Get detailed information about a specific user",
)
async def get_user(
    username: str = USERNAME_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        user_data = await db.get_user_by_username(username)
        if not user_data:
            raise HTTPNotFoundError(detail=_("User not found"))

        user_uuid = user_data.get("uuid", "")
        cred_key = f"user_webauthn_creds:{user_uuid}"
        creds = await db.get(cred_key) or []

        return {
            "username": user_data.get("username"),
            "uuid": user_data.get("uuid"),
            "display_name": user_data.get("full_name"),
            "email": user_data.get("email"),
            "roles": user_data.get("roles", ["user"]),
            "policy_roles": normalise_slugs(user_data.get("policy_roles") or []),
            "is_active": user_data.get("is_active", True),
            "auth_method": user_data.get("auth_method", "password"),
            "two_fa_method": user_data.get("two_fa_method"),
            "credential_count": len(creds) if isinstance(creds, list) else 0,
            "created_at": user_data.get("created_at"),
            "updated_at": user_data.get("updated_at"),
            "last_login": user_data.get("last_login"),
        }

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        logger.exception("Error getting user: %s", e)
        raise HTTPInternalError(detail=_("Failed to get user")) from e
