#!/usr/bin/env python3

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import pytz

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.x509 import load_pem_x509_certificate

from ...core.config import get_config
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...infrastructure.logging.logger_factory import get_module_logger
from ...scheduling.schedule_validator import ScheduleValidator
from ..models import (
    ActiveUserSession,
    UserContextHeartbeatRequest,
    UserContextLoginRequest,
    UserContextLogoutRequest,
    UserSessionPolicy,
)
from ..security_lock import account_lock, device_session_lock


def _matches_session_policy(data: dict, username: str, device_mac: str | None) -> bool:
    if data.get("username") != username:
        return False
    recorded = data.get("device_mac")
    if not recorded:
        return True
    if not device_mac:
        return False
    try:
        return DatabaseKeys.normalize_mac_for_key(
            recorded
        ) == DatabaseKeys.normalize_mac_for_key(device_mac)
    except ValueError:
        return False


class UserContextAuthenticator:

    def __init__(self):
        self.schedule_validator = ScheduleValidator()

    async def authenticate_user_context(
        self, request: UserContextLoginRequest
    ) -> tuple[bool, str, ActiveUserSession | None]:

        async def _audit(success: bool, reason: str | None) -> None:
            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_auth_attempt(
                    username=request.username,
                    success=success,
                    ip_address=request.ip_address or "unknown",
                    method="user_context",
                    failure_reason=reason,
                    additional_context={"device_mac": request.device_mac},
                )
            except Exception as audit_err:
                get_module_logger(__name__).debug(
                    f"log_auth_attempt side-effect failed (non-fatal): {audit_err}"
                )

        try:
            policy = await self._get_user_session_policy(
                request.username, request.device_mac
            )

            if not policy:
                get_module_logger(__name__).warning(
                    f"No policy found for {request.username}:{request.device_mac}"
                )
                await _audit(False, "policy_not_found")
                return False, "No policy found for this user and device", None

            if not policy.is_active:
                await _audit(False, "policy_inactive")
                return False, "Policy is inactive", None

            if policy.session_mode == "disabled":
                await _audit(False, "session_mode_disabled")
                return False, "User context authentication is disabled", None

            if policy.session_mode == "per_device":
                await _audit(False, "session_mode_per_device")
                return False, "Device uses per-device authentication mode", None

            if request.certificate:
                if not await self._validate_certificate(
                    request.certificate, request.device_mac
                ):
                    await _audit(False, "invalid_certificate")
                    return False, "Invalid client certificate", None

            if request.token:
                if not await self._validate_token(request.token, request.device_mac):
                    await _audit(False, "invalid_token")
                    return False, "Invalid authentication token", None

            access_allowed, reason = self.check_policy_schedule(policy)

            if not access_allowed:
                get_module_logger(__name__).info(
                    f"Access denied for {request.username}: {reason}"
                )

                await self._handle_unauthorized_access(
                    request.device_mac, policy.unauthorized_action
                )

                await _audit(False, f"access_denied:{reason}")
                return False, f"Access denied: {reason}", None

            session = await self._create_user_session(request, policy)

            get_module_logger(__name__).info(
                f"User context authentication successful: {request.username}@{request.device_mac}"
            )

            await _audit(True, None)
            return True, "Authentication successful", session

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error in user context authentication: {e}", exc_info=True
            )
            await _audit(False, f"system_error:{type(e).__name__}")
            return False, f"Authentication error: {e!s}", None

    async def authenticate_with_certificate(
        self, cert_pem: str, device_mac: str, ip_address: str
    ) -> tuple[bool, str, ActiveUserSession | None]:
        try:
            from api.certificates import certificate_manager

            try:
                cert = load_pem_x509_certificate(
                    cert_pem.encode("utf-8"), default_backend()
                )
            except Exception as parse_error:
                get_module_logger(__name__).error(
                    f"Certificate parsing failed: {parse_error}"
                )
                return False, "Invalid certificate format", None

            username = None
            for attribute in cert.subject:
                if attribute.oid == x509.oid.NameOID.COMMON_NAME:
                    if isinstance(attribute.value, str):
                        username = attribute.value
                    break

            if not username:
                get_module_logger(__name__).warning(
                    "No Common Name found in certificate"
                )
                return False, "Certificate missing username (CN)", None

            get_module_logger(__name__).info(
                f"Certificate authentication attempt for user: {username}, MAC: {device_mac}"
            )

            cert_valid = await certificate_manager.verify_certificate(
                cert_pem, username
            )
            if not cert_valid:
                get_module_logger(__name__).warning(
                    f"Certificate verification failed for {username}"
                )
                return False, "Certificate verification failed", None

            policy = await self._get_user_session_policy(username, device_mac)

            if not policy:
                get_module_logger(__name__).warning(
                    f"No policy found for {username}:{device_mac}"
                )
                return False, "No policy found for this user and device", None

            if not policy.is_active:
                return False, "Policy is inactive", None

            if policy.session_mode == "disabled":
                return False, "User context authentication is disabled", None

            access_allowed, reason = self.check_policy_schedule(policy)

            if not access_allowed:
                get_module_logger(__name__).info(
                    f"Access denied for {username}: {reason}"
                )

                await self._handle_unauthorized_access(
                    device_mac, policy.unauthorized_action
                )

                return False, f"Access denied: {reason}", None

            login_request = UserContextLoginRequest(
                device_mac=device_mac,
                username=username,
                certificate=cert_pem,
                ip_address=ip_address,
            )

            session = await self._create_user_session(login_request, policy)

            get_module_logger(__name__).info(
                f"Certificate authentication successful: {username}@{device_mac}"
            )

            return True, "Certificate authentication successful", session

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error in certificate authentication: {e}", exc_info=True
            )
            return False, f"Authentication error: {e!s}", None

    async def authenticate_with_passkey(
        self, username: str, device_mac: str, ip_address: str
    ) -> tuple[bool, str, ActiveUserSession | None]:
        try:
            get_module_logger(__name__).info(
                f"Passkey authentication successful for user: {username}, MAC: {device_mac}"
            )

            policy = await self._get_user_session_policy(username, device_mac)

            if not policy:
                get_module_logger(__name__).warning(
                    f"No policy found for {username}:{device_mac}"
                )
                return False, "No policy found for this user and device", None

            if not policy.is_active:
                return False, "Policy is inactive", None

            if policy.session_mode == "disabled":
                return False, "User context authentication is disabled", None

            access_allowed, reason = self.check_policy_schedule(policy)

            if not access_allowed:
                get_module_logger(__name__).info(
                    f"Access denied for {username}: {reason}"
                )

                await self._handle_unauthorized_access(
                    device_mac, policy.unauthorized_action
                )

                return False, f"Access denied: {reason}", None

            login_request = UserContextLoginRequest(
                device_mac=device_mac,
                username=username,
                ip_address=ip_address,
            )

            session = await self._create_user_session(login_request, policy)

            get_module_logger(__name__).info(
                f"Passkey authentication session created: {username}@{device_mac}"
            )

            return True, "Passkey authentication successful", session

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error in passkey authentication: {e}", exc_info=True
            )
            return False, f"Authentication error: {e!s}", None

    async def process_heartbeat(
        self, request: UserContextHeartbeatRequest
    ) -> tuple[bool, str]:
        async with device_session_lock(request.device_mac):
            try:
                session = await self._get_active_session(
                    request.device_mac, request.session_id
                )

                if not session:
                    return False, "Session not found"

                if not session.is_active:
                    return False, "Session is not active"

                if session.is_expired:
                    await self.terminate_session(session, "Session timeout")
                    return False, "Session has expired"

                policy = await self._get_user_session_policy(
                    session.username, session.device_mac
                )

                if not policy:
                    await self.terminate_session(session, "Policy not found")
                    return False, "Policy not found"

                if not policy.is_active or policy.session_mode == "disabled":
                    await self.terminate_session(
                        session, "Policy is inactive or disabled"
                    )
                    await self._handle_unauthorized_access(
                        session.device_mac, policy.unauthorized_action
                    )
                    return False, "Policy is inactive or disabled"

                if session.zone not in (policy.allowed_zones or ["guest"]):
                    await self.terminate_session(
                        session, "Session zone is no longer allowed"
                    )
                    await self._handle_unauthorized_access(
                        session.device_mac, policy.unauthorized_action
                    )
                    return False, "Session zone is no longer allowed"

                if policy.timeout_minutes > 0:
                    start = (
                        session.login_time
                        if policy.require_reauthentication
                        else session.last_heartbeat
                    )
                    deadline = start + timedelta(minutes=policy.timeout_minutes)
                    if session.expires_at is None or deadline < session.expires_at:
                        session.expires_at = deadline
                    if session.is_expired:
                        await self.terminate_session(session, "Session timeout")
                        return False, "Session has expired"

                access_allowed, reason = self.check_policy_schedule(policy)

                if not access_allowed:
                    get_module_logger(__name__).info(
                        f"Heartbeat: Access no longer allowed for {session.username}: {reason}"
                    )
                    await self.terminate_session(session, f"Access ended: {reason}")

                    await self._handle_unauthorized_access(
                        session.device_mac, policy.unauthorized_action
                    )

                    return False, f"Access revoked: {reason}"

                if not policy.require_reauthentication and policy.timeout_minutes > 0:
                    if session.heartbeat_expired:
                        await self.terminate_session(
                            session, "Session activity expired"
                        )
                        return False, "Session activity expired"
                    account = await db.get_user_by_username(session.username)
                    if not isinstance(account, dict) or not account.get(
                        "is_active", True
                    ):
                        await self.terminate_session(session, "Account unavailable")
                        return False, "Account unavailable"
                    session.expires_at = datetime.now(pytz.UTC) + timedelta(
                        minutes=policy.timeout_minutes
                    )
                    await self._apply_firewall_rules(session, policy)

                session.last_heartbeat = datetime.now(pytz.UTC)

                await db.set(
                    DatabaseKeys.active_user_session_key(session.device_mac),
                    session.model_dump(),
                    expire=3600,
                )

                return True, "Heartbeat processed"

            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error processing heartbeat: {e}", exc_info=True
                )
                return False, f"Heartbeat error: {e!s}"

    async def logout_user_context(
        self, request: UserContextLogoutRequest
    ) -> tuple[bool, str]:
        async with device_session_lock(request.device_mac):
            try:
                if request.session_id:
                    session = await self._get_active_session(
                        request.device_mac, request.session_id
                    )

                    if session:
                        await self.terminate_session(session, "User logout")
                        return True, "Session terminated"
                    return False, "Session not found"
                sessions_terminated = await self._terminate_all_device_sessions(
                    request.device_mac, "User logout"
                )

                return True, f"{sessions_terminated} session(s) terminated"

            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error in logout: {e}", exc_info=True
                )
                return False, f"Logout error: {e!s}"

    async def check_session_status(self, device_mac: str) -> dict[str, Any] | None:
        try:
            session_data = await db.get(
                DatabaseKeys.active_user_session_key(device_mac)
            )

            if not session_data:
                return None

            session = ActiveUserSession(**session_data)

            policy = await self._get_user_session_policy(
                session.username, session.device_mac
            )

            if not policy:
                return None

            access_allowed, reason = self.check_policy_schedule(policy)
            if (
                not session.is_active
                or not policy.is_active
                or policy.session_mode == "disabled"
            ):
                access_allowed, reason = False, "Policy or session is inactive"
            elif session.zone not in (policy.allowed_zones or ["guest"]):
                access_allowed, reason = False, "Session zone is no longer allowed"
            elif session.is_expired:
                access_allowed, reason = False, "Session has expired"
            elif policy.timeout_minutes > 0:
                start = (
                    session.login_time
                    if policy.require_reauthentication
                    else session.last_heartbeat
                )
                if datetime.now(pytz.UTC) > start + timedelta(
                    minutes=policy.timeout_minutes
                ):
                    access_allowed, reason = False, "Session has expired"

            return {
                "session_id": session.session_id,
                "username": session.username,
                "windows_username": session.windows_username,
                "zone": session.zone,
                "login_time": session.login_time.isoformat(),  # pylint: disable=no-member
                "last_heartbeat": session.last_heartbeat.isoformat(),  # pylint: disable=no-member
                "expires_at": (
                    session.expires_at.isoformat() if session.expires_at else None
                ),
                "is_active": session.is_active,
                "access_allowed": access_allowed,
                "access_reason": reason,
                "session_mode": policy.session_mode,
                "timeout_minutes": policy.timeout_minutes,
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking session status: {e}", exc_info=True
            )
            return None

    async def preview_account_session_policy(
        self, account: dict[str, Any], *, device_mac: str | None = None
    ) -> tuple[UserSessionPolicy | None, Literal["device", "account", "role"] | None]:
        username = account["username"]
        wide_key = DatabaseKeys.user_session_policy_key(username, None)
        keys = (
            [DatabaseKeys.user_session_policy_key(username, device_mac), wide_key]
            if device_mac
            else [wide_key]
        )
        for key, row in zip(keys, await db.mget_confirmed_records(keys), strict=True):
            if row is None:
                continue
            policy = UserSessionPolicy.model_validate(row)
            if (
                policy.username != username
                or DatabaseKeys.user_session_policy_key(username, policy.device_mac)
                != key
            ):
                raise ValueError("Account policy does not match the requested scope")
            return policy, "account" if key == wide_key else "device"
        policy = await self._preview_legacy_session_policy(username, device_mac, keys)
        if policy is not None:
            return policy, "device" if policy.device_mac else "account"
        policy = await self._role_session_policy(username, confirmed_account=account)
        return (policy, "role") if policy is not None else (None, None)

    @staticmethod
    async def _preview_legacy_session_policy(
        username: str, device_mac: str | None, canonical_keys: list[str]
    ) -> UserSessionPolicy | None:
        candidates: dict[bool, list[UserSessionPolicy]] = {True: [], False: []}
        seen = set(canonical_keys)
        pattern = DatabaseKeys.user_session_policy_pattern(username)
        async for keys in db.iter_confirmed_key_batches(pattern, 500):
            batch = list(dict.fromkeys(key for key in keys if key not in seen))
            seen.update(batch)
            for start in range(0, len(batch), 100):
                for data in await db.mget_confirmed_records(batch[start : start + 100]):
                    if data is not None and _matches_session_policy(
                        data, username, device_mac
                    ):
                        policy = UserSessionPolicy.model_validate(data)
                        candidates[bool(policy.device_mac)].append(policy)
        applicable = candidates[True] or candidates[False]
        if len(applicable) > 1:
            raise ValueError("Multiple legacy session policies")
        return applicable[0] if applicable else None

    async def _get_user_session_policy(
        self, username: str, device_mac: str | None
    ) -> UserSessionPolicy | None:
        exact_key = (
            DatabaseKeys.user_session_policy_key(username, device_mac)
            if device_mac
            else None
        )
        wide_key = DatabaseKeys.user_session_policy_key(username, None)

        for key in (exact_key, wide_key):
            if not key:
                continue
            policy_data = await db.get(key)
            if policy_data:
                return UserSessionPolicy(**policy_data)

        legacy = await self._adopt_legacy_policy(
            username, device_mac, exact_key, wide_key
        )
        if legacy is not None:
            return legacy

        return await self._role_session_policy(username)

    @staticmethod
    async def _role_session_policy(
        username: str, *, confirmed_account: dict[str, Any] | None = None
    ) -> UserSessionPolicy | None:
        try:
            from ...auth.roles.store import normalise_slugs, role_store

            row = (
                confirmed_account
                if confirmed_account is not None
                else await db.get_user_by_username(username)
            )
            if not row:
                return None
            for slug in normalise_slugs(row.get("policy_roles") or []):
                role = (
                    await role_store.get_role(slug, require_complete=True)
                    if confirmed_account is not None
                    else await role_store.get_role(slug)
                )
                template = role.defaults.session_policy if role else None
                if template is None:
                    continue
                return UserSessionPolicy(
                    policy_id=f"role-{slug}",
                    username=username,
                    device_mac=None,
                    device_name=f"role:{slug}",
                    session_mode=template.session_mode,
                    timeout_minutes=template.timeout_minutes,
                    require_reauthentication=template.require_reauthentication,
                    allowed_zones=list(template.allowed_zones),
                    schedule=template.schedule,
                    calendar_restrictions=template.calendar_restrictions,
                    unauthorized_action=template.unauthorized_action,
                    created_by=f"role:{slug}",
                    is_active=True,
                )
        except Exception as exc:
            if confirmed_account is not None:
                raise
            get_module_logger(__name__).debug(
                "role session policy lookup failed for %s: %s", username, exc
            )
        return None

    @staticmethod
    async def _adopt_legacy_policy(
        username: str,
        device_mac: str | None,
        exact_key: str | None,
        wide_key: str,
    ) -> UserSessionPolicy | None:
        logger = get_module_logger(__name__)
        try:
            cursor = 0
            candidates: list[tuple[str, dict]] = []
            pattern = DatabaseKeys.user_session_policy_pattern(username)
            while True:
                cursor, keys = await db.scan(cursor=cursor, match=pattern, count=100)
                for key, data in zip(keys, await db.mget(keys) if keys else []):
                    if data and key not in (exact_key, wide_key):
                        candidates.append((key, data))
                if cursor == 0:
                    break
        except Exception as exc:
            logger.debug("legacy policy scan failed for %s: %s", username, exc)
            return None

        for key, data in sorted(candidates, key=lambda kv: not kv[1].get("device_mac")):
            if not _matches_session_policy(data, username, device_mac):
                continue
            try:
                policy = UserSessionPolicy(**data)
            except Exception as exc:
                logger.warning("skipping unreadable policy at %s: %s", key, exc)
                continue
            canonical = DatabaseKeys.user_session_policy_key(
                policy.username, policy.device_mac
            )
            if canonical != key:
                await db.set(canonical, policy.model_dump())
                await db.delete(key)
                logger.info("migrated session policy %s -> %s", key, canonical)
            return policy

        return None

    def check_policy_schedule(self, policy: UserSessionPolicy) -> tuple[bool, str]:
        if policy.session_mode in ["per_device", "per_user"]:
            if policy.calendar_restrictions:
                return ScheduleValidator.is_access_allowed(
                    None, policy.calendar_restrictions
                )
            return True, "No schedule restrictions"

        if policy.session_mode == "per_user_with_schedule":
            return ScheduleValidator.is_access_allowed(
                policy.schedule, policy.calendar_restrictions
            )

        return True, "Access allowed"

    async def _create_user_session(
        self, request: UserContextLoginRequest, policy: UserSessionPolicy
    ) -> ActiveUserSession:
        async with account_lock(request.username), device_session_lock(
            request.device_mac
        ):
            user = await db.get_user_by_username(request.username)
            if not isinstance(user, dict) or not user.get("is_active", True):
                raise ValueError("Account unavailable")
            expires_at = None
            if policy.timeout_minutes > 0:
                expires_at = datetime.now(pytz.UTC) + timedelta(
                    minutes=policy.timeout_minutes
                )

            zone = policy.allowed_zones[0] if policy.allowed_zones else "guest"

            session = ActiveUserSession(
                device_mac=request.device_mac,
                username=request.username,
                windows_username=request.windows_username,
                zone=zone,
                ip_address=request.ip_address,
                expires_at=expires_at,
                policy_id=policy.policy_id,
            )

            await db.set(
                DatabaseKeys.active_user_session_key(request.device_mac),
                session.model_dump(),
                expire=(
                    3600 if policy.timeout_minutes == 0 else policy.timeout_minutes * 60
                ),
            )

            await db.sadd(
                DatabaseKeys.ACTIVE_SESSIONS_INDEX,
                DatabaseKeys.normalize_mac_for_key(request.device_mac),
            )

            get_module_logger(__name__).info(
                f"Created session {session.session_id} for {request.username}@{request.device_mac}"
            )

            self._schedule_dns_reapply(f"session-start:{request.username}")

            applied = await self._apply_firewall_rules(session, policy)
            if not applied:
                await db.delete(
                    DatabaseKeys.active_user_session_key(request.device_mac)
                )
                await db.srem(
                    DatabaseKeys.ACTIVE_SESSIONS_INDEX,
                    DatabaseKeys.normalize_mac_for_key(request.device_mac),
                )
                raise RuntimeError(
                    f"Firewall policy enforcement rejected for {request.device_mac} in zone {zone}"
                )

            return session

    @staticmethod
    def _schedule_dns_reapply(reason: str) -> None:
        try:
            from ..roles.store import schedule_dns_reapply

            schedule_dns_reapply(reason)
        except Exception as exc:
            get_module_logger(__name__).debug(
                "dns re-apply scheduling failed (%s): %s", reason, exc
            )

    async def terminate_session(self, session: ActiveUserSession, reason: str) -> bool:
        async with device_session_lock(session.device_mac):
            current = await db.get(
                DatabaseKeys.active_user_session_key(session.device_mac)
            )
            if (
                not isinstance(current, dict)
                or current.get("session_id") != session.session_id
                or current.get("username") != session.username
                or not current.get("is_active", True)
            ):
                return False
            get_module_logger(__name__).info(
                f"Terminating session {session.session_id}: {reason}"
            )

            session.is_active = False

            await db.set(
                DatabaseKeys.active_user_session_key(session.device_mac),
                session.model_dump(),
                expire=86400,
            )

            await self._remove_firewall_rules(session.device_mac)
            await self._record_portal_session_end(session, reason)
            return True

    async def _record_portal_session_end(
        self, session: ActiveUserSession, reason: str
    ) -> None:
        self._schedule_dns_reapply(f"session-end:{session.username}")
        await db.srem(
            DatabaseKeys.ACTIVE_SESSIONS_INDEX,
            DatabaseKeys.normalize_mac_for_key(session.device_mac),
        )
        await db.rpush(
            f"session_audit:{session.username}",
            {
                "session_id": session.session_id,
                "device_mac": session.device_mac,
                "terminated_at": datetime.now(pytz.UTC).isoformat(),
                "reason": reason,
            },
        )

    async def _terminate_portal_record_confirmed(
        self, key: str, session: ActiveUserSession, reason: str
    ) -> bool:
        async with device_session_lock(session.device_mac):
            (current,) = await db.mget_confirmed_records([key])
            if current is None:
                return False
            if (
                not isinstance(current, dict)
                or current.get("session_id") != session.session_id
                or current.get("username") != session.username
            ):
                return False
            if await self._remove_firewall_rules(session.device_mac) is not True:
                return False
            if await db.delete_confirmed(key, file_first=True) is not True:
                return False

            await self._record_portal_session_end(session, reason)
            return True

    async def _terminate_user_sessions_confirmed(
        self, username: str, reason: str
    ) -> int:
        ended = 0
        incomplete = False
        seen: set[str] = set()
        async with account_lock(username):
            async for keys in db.iter_confirmed_key_batches(
                f"{DatabaseKeys.ACTIVE_USER_SESSION_PREFIX}*", 100
            ):
                for offset in range(0, len(keys), 100):
                    batch = list(
                        dict.fromkeys(
                            key
                            for key in keys[offset : offset + 100]
                            if key not in seen
                        )
                    )
                    seen.update(batch)
                    records = await db.mget_confirmed_records(batch)
                    for key, record in zip(batch, records, strict=True):
                        if record is None:
                            continue
                        if not isinstance(record, dict) or not isinstance(
                            record.get("username"), str
                        ):
                            raise RuntimeError(
                                "Portal session ownership could not be determined"
                            )
                        if record["username"] != username:
                            continue
                        session = ActiveUserSession(**record)
                        if key != DatabaseKeys.active_user_session_key(
                            session.device_mac
                        ):
                            raise RuntimeError(
                                "Portal session record could not be validated"
                            )
                        if await self._terminate_portal_record_confirmed(
                            key, session, reason
                        ):
                            ended += 1
                        else:
                            incomplete = True
        if incomplete:
            raise RuntimeError("Portal session withdrawal was not confirmed")
        return ended

    async def terminate_user_sessions(
        self, username: str, reason: str, *, strict: bool = False
    ) -> int:
        if strict:
            return await self._terminate_user_sessions_confirmed(username, reason)

        ended = 0
        for record in await self.get_active_session_records():
            if not isinstance(record, dict) or record.get("username") != username:
                continue
            if not record.get("is_active", True):
                continue
            try:
                if await self.terminate_session(ActiveUserSession(**record), reason):
                    ended += 1
            except Exception as exc:
                get_module_logger(__name__).warning(
                    f"could not end portal session of {username}: {exc}"
                )
        return ended

    async def _terminate_all_device_sessions(self, device_mac: str, reason: str) -> int:
        session_data = await db.get(DatabaseKeys.active_user_session_key(device_mac))

        if session_data:
            session = ActiveUserSession(**session_data)
            return int(await self.terminate_session(session, reason))

        return 0

    async def _get_active_session(
        self, device_mac: str, session_id: str
    ) -> ActiveUserSession | None:
        session_data = await db.get(DatabaseKeys.active_user_session_key(device_mac))

        if not session_data:
            return None

        session = ActiveUserSession(**session_data)

        if session.session_id != session_id:
            return None

        return session

    async def _validate_certificate(
        self, certificate_pem: str, device_mac: str
    ) -> bool:
        try:
            try:
                cert = load_pem_x509_certificate(
                    certificate_pem.encode("utf-8"), default_backend()
                )
            except Exception as parse_error:
                get_module_logger(__name__).error(
                    f"Certificate parsing failed for device {device_mac}: {parse_error}"
                )
                return False

            if not self._device_certificate_is_current(cert, device_mac):
                return False
            if not self._verify_device_certificate_issuer(cert, device_mac):
                return False
            if not self._verify_device_certificate_subject(cert, device_mac):
                return False
            if not await self._device_certificate_is_unrevoked(cert, device_mac):
                return False

            get_module_logger(__name__).info(
                f"Certificate validation successful for device {device_mac}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Certificate validation error for device {device_mac}: {e}"
            )
            return False

    @staticmethod
    def _device_certificate_is_current(cert: x509.Certificate, device_mac: str) -> bool:
        now = datetime.now(UTC)
        not_before = (
            cert.not_valid_before_utc
            if hasattr(cert, "not_valid_before_utc")
            else cert.not_valid_before.replace(tzinfo=UTC)
        )
        not_after = (
            cert.not_valid_after_utc
            if hasattr(cert, "not_valid_after_utc")
            else cert.not_valid_after.replace(tzinfo=UTC)
        )

        if now < not_before:
            get_module_logger(__name__).warning(
                f"Certificate not yet valid for device {device_mac}: valid from {not_before}"
            )
            return False

        if now > not_after:
            get_module_logger(__name__).warning(
                f"Certificate expired for device {device_mac}: expired on {not_after}"
            )
            return False
        return True

    @staticmethod
    def _verify_device_certificate_issuer(
        cert: x509.Certificate, device_mac: str
    ) -> bool:
        try:
            import os

            from cryptography.hazmat.primitives.asymmetric import padding, rsa

            ca_cert_path = get_config().security.CA_CERT_PATH
            if os.path.exists(ca_cert_path):
                with open(ca_cert_path, "rb") as f:
                    ca_cert = load_pem_x509_certificate(f.read(), default_backend())

                ca_public_key = ca_cert.public_key()

                try:
                    if isinstance(ca_public_key, rsa.RSAPublicKey):
                        ca_public_key.verify(
                            cert.signature,
                            cert.tbs_certificate_bytes,
                            padding.PKCS1v15(),
                            cert.signature_hash_algorithm,
                        )
                    else:
                        get_module_logger(__name__).warning(
                            f"Non-RSA CA key type detected: {type(ca_public_key).__name__}"
                        )
                        if not get_config().debug_mode:
                            get_module_logger(__name__).error(
                                "Non-RSA CA certificates not supported in production"
                            )
                            return False

                    get_module_logger(__name__).debug(
                        f"Certificate signature verified successfully for device {device_mac}"
                    )

                except InvalidSignature:
                    get_module_logger(__name__).error(
                        f"Certificate signature verification failed for device {device_mac}"
                    )
                    return False
                except Exception as verify_error:
                    get_module_logger(__name__).error(
                        f"Certificate signature verification error for device {device_mac}: {verify_error}"
                    )
                    if not get_config().debug_mode:
                        return False
            else:
                get_module_logger(__name__).warning(
                    f"CA certificate not found at {ca_cert_path}, skipping signature verification"
                )
                if not get_config().debug_mode:
                    get_module_logger(__name__).error(
                        "CA certificate required for production - failing secure"
                    )
                    return False
        except Exception as sig_error:
            get_module_logger(__name__).error(
                f"Error verifying certificate signature for device {device_mac}: {sig_error}"
            )
            if not get_config().debug_mode:
                return False
        return True

    @staticmethod
    def _verify_device_certificate_subject(
        cert: x509.Certificate, device_mac: str
    ) -> bool:
        try:
            subject_cn = cert.subject.get_attributes_for_oid(
                x509.oid.NameOID.COMMON_NAME
            )
            if subject_cn:
                raw_cn = subject_cn[0].value
                cn_value = (
                    raw_cn.decode() if isinstance(raw_cn, bytes) else raw_cn
                ).lower()
                device_mac_normalized = (
                    device_mac.lower().replace(":", "").replace("-", "")
                )

                cn_normalized = cn_value.replace(":", "").replace("-", "")

                max_len = max(len(device_mac_normalized), len(cn_normalized))
                device_mac_padded = device_mac_normalized.ljust(max_len, "\x00")
                cn_padded = cn_normalized.ljust(max_len, "\x00")

                if not secrets.compare_digest(device_mac_padded, cn_padded):
                    get_module_logger(__name__).warning(
                        f"Certificate CN '{cn_value}' does not exactly match device MAC {device_mac}"
                    )
                    get_module_logger(__name__).warning(
                        f"Expected: {device_mac_normalized}, Got: {cn_normalized}"
                    )
                    if not get_config().debug_mode:
                        return False
            else:
                get_module_logger(__name__).warning(
                    f"Certificate has no Common Name for device {device_mac}"
                )
                if not get_config().debug_mode:
                    return False
        except Exception as subject_error:
            get_module_logger(__name__).error(
                f"Error validating certificate subject for device {device_mac}: {subject_error}"
            )
            if not get_config().debug_mode:
                return False
        return True

    async def _device_certificate_is_unrevoked(
        self, cert: x509.Certificate, device_mac: str
    ) -> bool:
        security = get_config().security
        if getattr(security, "CRL_URL", None):
            try:
                revoked_serials = await self._get_revoked_serials()
                if cert.serial_number in revoked_serials:
                    get_module_logger(__name__).error(
                        f"Certificate revoked for device {device_mac}: serial {cert.serial_number}"
                    )
                    return False
            except Exception as crl_error:
                get_module_logger(__name__).error(
                    f"Error checking certificate revocation for device {device_mac}: {crl_error}"
                )
                if not getattr(security, "ALLOW_REVOCATION_CHECK_FAILURE", False):
                    return False
        return True

    async def _get_revoked_serials(self) -> set:
        try:
            revoked_list = await db.get("certificate_revocation_list")
            if revoked_list and isinstance(revoked_list, list):
                return set(revoked_list)

            if hasattr(get_config().security, "REVOCATION_LIST_FILE"):
                import os

                if os.path.exists(get_config().security.REVOCATION_LIST_FILE):
                    with open(
                        get_config().security.REVOCATION_LIST_FILE,
                        encoding="utf-8",
                    ) as f:
                        serials = [
                            int(line.strip()) for line in f if line.strip().isdigit()
                        ]
                        return set(serials)

            return set()
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error retrieving revoked certificate list: {e}"
            )
            return set()

    async def _validate_token(self, token: str, device_mac: str) -> bool:
        stored_token = await db.get(f"device_token:{device_mac}")

        import secrets

        return secrets.compare_digest(stored_token or "", token or "")

    async def _apply_firewall_rules(
        self, session: ActiveUserSession, policy: UserSessionPolicy
    ) -> bool:
        from ...network.firewall import FirewallManager

        firewall = FirewallManager()
        duration_hours = (
            policy.timeout_minutes / 60 if policy.timeout_minutes > 0 else 24
        )

        get_module_logger(__name__).info(
            f"FLOW[AUTH-FW]: Applying firewall rules - MAC: {session.device_mac}, "
            f"zone: {session.zone}, user: {session.username}, "
            f"temporary: True, duration_hours: {duration_hours}"
        )

        try:
            result = await firewall.add_device_to_zone(
                mac_address=session.device_mac,
                zone=session.zone,
                temporary=True,
                duration_hours=duration_hours,
            )

            if result:
                get_module_logger(__name__).info(
                    f"FLOW[AUTH-FW]: SUCCESS - Firewall rules applied for {session.device_mac} in zone {session.zone}, "
                    f"result: {result}"
                )
                return True
            else:
                get_module_logger(__name__).error(
                    f"FLOW[AUTH-FW]: REJECTED - Firewall rules rejected for {session.device_mac} in zone {session.zone}"
                )
                return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"FLOW[AUTH-FW]: ERROR - Failed to apply firewall rules: {e}",
                exc_info=True,
            )
            return False

    async def _remove_firewall_rules(self, device_mac: str) -> bool:
        from ...network.firewall import FirewallManager

        firewall = FirewallManager()

        try:
            res = await firewall.remove_device_from_all_zones(device_mac)
            if res:
                get_module_logger(__name__).info(
                    f"Firewall rules removed for {device_mac}"
                )
                return True
            else:
                get_module_logger(__name__).warning(
                    f"Firewall rules removal returned false for {device_mac}"
                )
                return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error removing firewall rules: {e}", exc_info=True
            )
            return False

    async def _handle_unauthorized_access(self, device_mac: str, action: str):
        if action == "block":
            await self._remove_firewall_rules(device_mac)
            get_module_logger(__name__).info(f"Blocked network access for {device_mac}")

        elif action == "quarantine":
            from ...network.firewall import FirewallManager
            from ...network.zones.models import DEFAULT_ZONE_ID

            firewall = FirewallManager()
            await firewall.add_device_to_zone(
                device_mac, DEFAULT_ZONE_ID, temporary=False
            )
            get_module_logger(__name__).info(f"Moved {device_mac} to quarantine zone")

        elif action == "isolation":
            from ...network.firewall import FirewallManager

            firewall = FirewallManager()
            await firewall.add_device_to_zone(device_mac, "isolation", temporary=False)
            get_module_logger(__name__).info(f"Moved {device_mac} to isolation zone")

    async def get_active_session_records(
        self, *, require_complete: bool = False, username: str | None = None
    ) -> list[Any]:
        from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

        require_complete = require_complete or username is not None
        try:
            primary_only = require_complete and not (IS_DEVELOPMENT or IS_WINDOWS)
            index = DatabaseKeys.ACTIVE_SESSIONS_INDEX
            if primary_only:
                members = await db.smembers_confirmed(index, primary_only=True)
                read = db.mget_primary
            else:
                members = await db.smembers(index)
                read = db.mget_confirmed_records if require_complete else db.mget
            if not members:
                return []

            macs: list[str] = []
            stale: list[str] = []
            for member in members:
                try:
                    DatabaseKeys.normalize_mac_for_key(member)
                except (ValueError, TypeError):
                    stale.append(member)
                else:
                    macs.append(member)

            live: list[Any] = []
            seen: set[str] = set()
            for offset in range(0, len(macs), 100):
                batch = macs[offset : offset + 100]
                records = await read(
                    [DatabaseKeys.active_user_session_key(mac) for mac in batch]
                )
                for mac, record in zip(batch, records, strict=require_complete):
                    if record is None or (not record and username is None):
                        stale.append(mac)
                        continue
                    if username is not None:
                        if not isinstance(record, dict) or not isinstance(
                            record.get("username"), str
                        ):
                            raise ValueError("Portal session ownership is unavailable")
                        if record["username"] != username:
                            continue
                        key = DatabaseKeys.active_user_session_key(mac)
                        if key != DatabaseKeys.active_user_session_key(
                            record["device_mac"]
                        ):
                            raise ValueError(
                                "Portal session record does not match its key"
                            )
                        if key in seen:
                            continue
                        seen.add(key)
                    live.append(record)

            if stale and not require_complete:
                await db.srem(DatabaseKeys.ACTIVE_SESSIONS_INDEX, *stale)
                get_module_logger(__name__).debug(
                    "pruned %d expired MAC(s) from %s",
                    len(stale),
                    DatabaseKeys.ACTIVE_SESSIONS_INDEX,
                )

            return live

        except Exception as e:
            if require_complete:
                raise
            get_module_logger(__name__).error(f"Error reading active sessions: {e}")
            return []

    async def get_active_sessions_count(self) -> int:
        return len(await self.get_active_session_records())

    async def get_total_policies_count(self, *, require_complete: bool = False) -> int:
        if require_complete:
            keys: set[str] = set()
            async for batch in db.iter_confirmed_key_batches(
                "user_session_policy:*", 100
            ):
                keys.update(batch)
            return len(keys)
        try:
            system_context = {
                "username": "system",
                "roles": ["admin"],
                "is_super_admin": True,
            }

            policy_keys = await db.keys(
                "user_session_policy:*", user_context=system_context
            )
            return len(policy_keys)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting total policies count: {e}"
            )
            return 0


user_context_authenticator = UserContextAuthenticator()
