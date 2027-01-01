#!/usr/bin/env python3

import asyncio
import secrets
import time
import uuid
from copy import deepcopy
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any
from weakref import WeakValueDictionary

from ...core.config import get_config
from ...core.database import db
from ...core.db_utils.bytes_json import sync_values_equal
from ...core.exceptions import AuthenticationError, SessionCreationError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.crypto_utils import CryptoUtils
from ...security.manager import security_manager

_SESSION_READ_BATCH_SIZE = 100

_SESSION_RESERVED_CLAIMS = frozenset(
    {
        "sub",
        "username",
        "roles",
        "type",
        "sid",
        "dfp",
        "device_fingerprint",
        "iat",
        "jti",
        "exp",
        "nbf",
        "iss",
        "aud",
    }
)


class SessionStatus(Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    SUSPENDED = "suspended"


@dataclass
class SessionInfo:
    session_id: str
    user_id: str
    device_fingerprint: str | None
    ip_address: str
    user_agent: str
    created_at: str
    last_activity: str
    expires_at: str
    status: SessionStatus
    access_token_hash: str
    refresh_token_hash: str | None
    session_salt: str
    device_name: str | None = None
    location: str | None = None
    is_mobile: bool = False
    concurrent_limit: int = 5
    extra_claims: dict[str, Any] | None = None

    def __post_init__(self):
        if isinstance(self.status, str):
            status_str = self.status
            if "." in status_str:
                status_str = status_str.split(".")[-1].lower()
            self.status = SessionStatus(status_str)


@dataclass(frozen=True, slots=True, repr=False)
class _SessionCacheRevision:

    previous: SessionInfo
    snapshot: dict


class EnhancedSessionManager:

    _ACTIVE_SESSION_INDEX_KEY = "index:session:active"

    def __init__(self):
        self.active_sessions: dict[str, SessionInfo] = {}
        self.user_sessions: dict[str, set[str]] = {}
        self.cleanup_task = None
        self._session_lock: asyncio.Lock | None = (
            None
        )
        self._refresh_locks: dict[str, asyncio.Lock] = {}
        self._login_locks: WeakValueDictionary[str, asyncio.Lock] = (
            WeakValueDictionary()
        )
        import os

        config = get_config()
        self.session_limits = {
            "admin": config.security.SESSION_LIMIT_ADMIN,
            "user": config.security.SESSION_LIMIT_USER,
            "operator": config.security.SESSION_LIMIT_OPERATOR,
            "viewer": config.security.SESSION_LIMIT_VIEWER,
        }

        session_timeout_seconds = config.security.SESSION_TIMEOUT_MINUTES * 60

        self.base_timeouts = {
            "idle": int(
                os.getenv("ZT_SESSION_IDLE_TIMEOUT", str(session_timeout_seconds))
            ),
            "absolute": config.security.SESSION_ABSOLUTE_TIMEOUT_SECONDS,
            "high_risk": config.security.SESSION_HIGH_RISK_TIMEOUT_SECONDS,
            "critical_risk": config.security.SESSION_CRITICAL_RISK_TIMEOUT_SECONDS,
        }

        self.elevated_sessions = {}

        self.session_activity = {}

    def _get_session_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        owner = getattr(self._session_lock, "_loop", None)
        if self._session_lock is None or (owner is not None and owner is not loop):
            self._session_lock = asyncio.Lock()
        return self._session_lock

    def _get_login_lock(self, user_id: str) -> asyncio.Lock:
        lock = self._login_locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self._login_locks[user_id] = lock
        return lock

    def _get_refresh_lock(self, session_id: str) -> asyncio.Lock:
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        lock = self._refresh_locks.get(session_id)
        if lock is not None:
            lock_loop = getattr(lock, "_loop", None)
            if lock_loop is not None and (
                current_loop is None
                or lock_loop != current_loop
                or lock_loop.is_closed()
            ):
                lock = None
        if lock is None:
            lock = asyncio.Lock()
            self._refresh_locks[session_id] = lock

        if len(self._refresh_locks) > 64:
            for sid in list(self._refresh_locks):
                if sid == session_id:
                    continue
                candidate = self._refresh_locks[sid]
                if not candidate.locked() and not getattr(candidate, "_waiters", None):
                    del self._refresh_locks[sid]
        return lock

    async def start(self):
        get_module_logger(__name__).info("🔐 Starting Enhanced Session Manager")

        await self._load_existing_sessions()

        self.cleanup_task = asyncio.create_task(self._session_cleanup_loop())

    async def stop(self):
        get_module_logger(__name__).info("⏹️ Stopping Enhanced Session Manager")

        if self.cleanup_task:
            self.cleanup_task.cancel()
            try:
                await self.cleanup_task
            except asyncio.CancelledError:
                get_module_logger(__name__).info(
                    "Session cleanup task cancelled gracefully"
                )

    async def _find_duplicate_session(
        self,
        user_id: str,
        device_fingerprint: str | None,
        ip_address: str,
        user_agent: str,
    ) -> SessionInfo | None:
        session_ids = list(self.user_sessions.get(user_id, set()))
        for sid in session_ids:
            session_info = await self._get_session(sid)
            if not session_info or session_info.status != SessionStatus.ACTIVE:
                continue
            if session_info.user_id != user_id:
                continue
            if device_fingerprint is not None and session_info.device_fingerprint:
                if (
                    session_info.device_fingerprint == device_fingerprint
                    and session_info.ip_address == ip_address
                ):
                    return session_info
                continue
            if device_fingerprint is None and session_info.device_fingerprint is None:
                if (
                    session_info.ip_address == ip_address
                    and session_info.user_agent == user_agent
                ):
                    return session_info
        return None

    @staticmethod
    def _validated_extra_claims(
        extra_claims: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        if extra_claims is None:
            return None
        if not isinstance(extra_claims, dict):
            raise AuthenticationError("Invalid session claims")
        snapshot = deepcopy(extra_claims)
        if not isinstance(snapshot, dict) or any(
            type(key) is not str or key in _SESSION_RESERVED_CLAIMS for key in snapshot
        ):
            raise AuthenticationError("Invalid session claims")
        return snapshot

    async def _rotate_tokens_in_session(
        self,
        session_info: SessionInfo,
        user_roles: list[str],
        extra_claims: dict[str, Any] | None,
        user_uuid: str | None,
        access_token_ttl_minutes: int | None,
    ) -> tuple[str, str, SessionInfo]:
        extra_claims = self._validated_extra_claims(extra_claims)
        revision = self._capture_session_revision(session_info)
        session_info = deepcopy(session_info)
        subject_identifier = user_uuid or session_info.user_id
        effective_access_ttl = (
            access_token_ttl_minutes
            or get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES
        )
        access_token_data = {
            "sub": subject_identifier,
            "username": session_info.user_id,
            "roles": user_roles,
            "type": "access",
            "sid": session_info.session_id,
            "dfp": session_info.device_fingerprint,
            "iat": int(time.time()),
            "jti": secrets.token_hex(16),
        }
        if extra_claims:
            access_token_data.update(extra_claims)
        refresh_token_data = {
            "sub": subject_identifier,
            "username": session_info.user_id,
            "type": "refresh",
            "sid": session_info.session_id,
            "dfp": session_info.device_fingerprint,
            "iat": int(time.time()),
            "jti": secrets.token_hex(16),
        }
        access_token = security_manager.create_jwt_token(
            access_token_data, timedelta(minutes=effective_access_ttl)
        )
        refresh_token = security_manager.create_jwt_token(
            refresh_token_data,
            timedelta(days=get_config().security.REFRESH_TOKEN_EXPIRE_DAYS),
        )
        new_access_hash = CryptoUtils.hash_string(
            access_token, session_info.session_salt
        )
        new_refresh_hash = CryptoUtils.hash_string(
            refresh_token, session_info.session_salt
        )
        old_refresh_hash = session_info.refresh_token_hash
        if session_info.access_token_hash:
            await db.delete(f"access_token:{session_info.access_token_hash}")
        if session_info.refresh_token_hash:
            await db.delete(f"refresh_token:{session_info.refresh_token_hash}")
        session_info.access_token_hash = new_access_hash
        session_info.refresh_token_hash = new_refresh_hash
        session_info.last_activity = datetime.now(UTC).isoformat()
        if extra_claims:
            session_info.extra_claims = extra_claims
        await self._publish_session(session_info, effective_access_ttl, revision)
        await self._record_replay_grace(
            old_refresh_hash, access_token, refresh_token, session_info.session_id
        )
        return (access_token, refresh_token, session_info)

    async def reissue_tokens_for_session(
        self,
        session_info: SessionInfo,
        user_roles: list[str],
        extra_claims: dict[str, Any] | None,
        user_uuid: str | None,
        access_token_ttl_minutes: int | None,
    ) -> tuple[str, str, SessionInfo]:
        async with self._get_refresh_lock(session_info.session_id):
            return await self._rotate_tokens_in_session(
                session_info,
                user_roles,
                extra_claims,
                user_uuid,
                access_token_ttl_minutes,
            )

    async def create_session(
        self,
        user_id: str,
        user_roles: list[str],
        device_fingerprint: str | None,
        ip_address: str,
        user_agent: str,
        device_name: str | None = None,
        extra_claims: dict[str, Any] | None = None,
        user_uuid: str | None = None,
        access_token_ttl_minutes: int | None = None,
    ) -> tuple[str, str, SessionInfo]:
        try:
            extra_claims = self._validated_extra_claims(extra_claims)
            async with self._get_login_lock(user_id):
                duplicate = await self._find_duplicate_session(
                    user_id, device_fingerprint, ip_address, user_agent
                )
                if duplicate is not None:
                    access_token, refresh_token, session_info = (
                        await self.reissue_tokens_for_session(
                            duplicate,
                            user_roles,
                            extra_claims,
                            user_uuid,
                            access_token_ttl_minutes,
                        )
                    )
                    get_module_logger(__name__).info(
                        f"Reused existing session for user {user_id}: {session_info.session_id} (rotated tokens)"
                    )
                    return (access_token, refresh_token, session_info)
                return await self._create_new_session(
                    user_id,
                    user_roles,
                    device_fingerprint,
                    ip_address,
                    user_agent,
                    device_name,
                    extra_claims,
                    user_uuid,
                    access_token_ttl_minutes,
                )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to create session for user {user_id}: {e}"
            )
            raise SessionCreationError(f"Failed to create session: {e!s}")

    async def _finish_session_creation(
        self, session_info: SessionInfo, created_at: datetime, user_roles: list[str]
    ) -> None:
        session_id = session_info.session_id
        user_id = session_info.user_id
        ip_address = session_info.ip_address
        async with self._get_session_lock():
            if user_id not in self.user_sessions:
                self.user_sessions[user_id] = set()
            self.user_sessions[user_id].add(session_id)
        try:
            await db.zadd(
                self._ACTIVE_SESSION_INDEX_KEY, session_id, created_at.timestamp()
            )
        except Exception as _idx_err:
            get_module_logger(__name__).debug(
                f"active-session index zadd failed: {_idx_err}"
            )
        get_module_logger(__name__).info(
            f"Created new session for user {user_id}: {session_id}"
        )
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="session_created",
                username=user_id,
                details={"session_id": session_id, "ip_address": ip_address},
                severity="low",
            )
        except Exception as audit_err:
            get_module_logger(__name__).debug(
                f"session_created audit emit failed: {audit_err}"
            )
        if "admin" in (user_roles or []):
            try:
                from ...admin.dashboard_prewarm import prewarm_on_login

                asyncio.create_task(prewarm_on_login(user_id))
            except Exception as _prewarm_err:
                get_module_logger(__name__).debug(
                    f"login prewarm scheduling failed: {_prewarm_err}"
                )

    async def _create_new_session(
        self,
        user_id: str,
        user_roles: list[str],
        device_fingerprint: str | None,
        ip_address: str,
        user_agent: str,
        device_name: str | None = None,
        extra_claims: dict[str, Any] | None = None,
        user_uuid: str | None = None,
        access_token_ttl_minutes: int | None = None,
    ) -> tuple[str, str, SessionInfo]:
        await self._enforce_session_limits(user_id, user_roles)
        session_id = f"sess_{uuid.uuid4().hex}"
        subject_identifier = user_uuid or user_id
        access_token_data = {
            "sub": subject_identifier,
            "username": user_id,
            "roles": user_roles,
            "type": "access",
            "sid": session_id,
            "dfp": device_fingerprint,
            "iat": int(time.time()),
            "jti": secrets.token_hex(16),
        }
        if extra_claims:
            access_token_data.update(extra_claims)
        refresh_token_data = {
            "sub": subject_identifier,
            "username": user_id,
            "type": "refresh",
            "sid": session_id,
            "dfp": device_fingerprint,
            "iat": int(time.time()),
            "jti": secrets.token_hex(16),
        }
        effective_access_ttl = (
            access_token_ttl_minutes
            or get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES
        )
        access_token = security_manager.create_jwt_token(
            access_token_data, timedelta(minutes=effective_access_ttl)
        )
        refresh_token = security_manager.create_jwt_token(
            refresh_token_data,
            timedelta(days=get_config().security.REFRESH_TOKEN_EXPIRE_DAYS),
        )
        session_salt = secrets.token_hex(32)
        access_token_hash = CryptoUtils.hash_string(access_token, session_salt)
        refresh_token_hash = CryptoUtils.hash_string(refresh_token, session_salt)
        primary_role = self._get_primary_role(user_roles)
        concurrent_limit = self.session_limits.get(primary_role, 5)
        now = datetime.now(UTC)
        expires_at = now + timedelta(
            days=get_config().security.REFRESH_TOKEN_EXPIRE_DAYS
        )
        session_info = SessionInfo(
            session_id=session_id,
            user_id=user_id,
            device_fingerprint=device_fingerprint,
            ip_address=ip_address,
            user_agent=user_agent,
            created_at=now.isoformat(),
            last_activity=now.isoformat(),
            expires_at=expires_at.isoformat(),
            status=SessionStatus.ACTIVE,
            access_token_hash=access_token_hash,
            refresh_token_hash=refresh_token_hash,
            session_salt=session_salt,
            device_name=device_name,
            is_mobile=self._is_mobile_device(user_agent),
            concurrent_limit=concurrent_limit,
            extra_claims=extra_claims,
        )
        await self._publish_session(session_info, effective_access_ttl)
        await self._finish_session_creation(session_info, now, user_roles)
        return access_token, refresh_token, session_info

    async def validate_session(
        self,
        access_token: str,
        ip_address: str,
        device_fingerprint: str | None = None,
    ) -> SessionInfo | None:
        try:
            payload = security_manager.verify_jwt_token(
                access_token, device_fingerprint
            )
            if not payload:
                return None
            if payload.get("type", "access") != "access":
                get_module_logger(__name__).warning(
                    "validate_session: rejected a non-access token"
                )
                return None

            session_id = payload.get("sid")
            if not session_id:
                get_module_logger(__name__).warning("Token missing session ID")
                return None

            session_info = await self._get_session(session_id)
            if not session_info:
                get_module_logger(__name__).warning(f"Session not found: {session_id}")
                return None

            if session_info.status != SessionStatus.ACTIVE:
                get_module_logger(__name__).warning(
                    f"Session not active: {session_id} (status: {session_info.status})"
                )
                return None

            token_hash = CryptoUtils.hash_string(
                access_token, session_info.session_salt
            )
            if not secrets.compare_digest(
                token_hash, session_info.access_token_hash or ""
            ):
                get_module_logger(__name__).warning(
                    f"Token hash mismatch for session: {session_id}"
                )
                return None

            if get_config().security.STRICT_VALIDATION_ENABLED:
                if not self._validate_ip_change(session_info.ip_address, ip_address):
                    get_module_logger(__name__).warning(
                        f"Suspicious IP change for session {session_id}: {session_info.ip_address} -> {ip_address}"
                    )
                    await self._log_suspicious_activity(
                        session_id,
                        "ip_change",
                        {"old_ip": session_info.ip_address, "new_ip": ip_address},
                    )

                if device_fingerprint and session_info.device_fingerprint:
                    if device_fingerprint != session_info.device_fingerprint:
                        get_module_logger(__name__).warning(
                            f"Device fingerprint mismatch for session: {session_id}"
                        )
                        return None

            await self._update_session_activity(session_id, ip_address, token_hash)

            if (
                session_info.status is not SessionStatus.ACTIVE
                or not secrets.compare_digest(
                    token_hash, session_info.access_token_hash or ""
                )
            ):
                return None
            return session_info

        except Exception as e:
            get_module_logger(__name__).error(f"Session validation error: {e}")
            return None

    async def _record_replay_grace(
        self,
        old_refresh_hash: str | None,
        new_access_token: str,
        new_refresh_token: str,
        session_id: str,
    ) -> None:
        grace = get_config().security.REFRESH_REPLAY_GRACE_SECONDS
        if grace > 0 and old_refresh_hash:
            await db.set(
                f"refresh_replay:{old_refresh_hash}",
                {
                    "access": new_access_token,
                    "refresh": new_refresh_token,
                    "sid": session_id,
                    "expires_at": time.time() + grace,
                },
                expire=grace,
            )

    async def _replay_rotated_tokens(
        self,
        consumed_token_hash: str,
        session_info: SessionInfo,
    ) -> tuple[str, str] | None:
        entry = await db.get(f"refresh_replay:{consumed_token_hash}")
        if isinstance(entry, dict):
            access = entry.get("access")
            refresh = entry.get("refresh")
            deadline = entry.get("expires_at")
            if (
                isinstance(access, str)
                and isinstance(refresh, str)
                and isinstance(deadline, (int, float))
                and not isinstance(deadline, bool)
                and time.time()
                < deadline
                <= time.time() + get_config().security.REFRESH_REPLAY_GRACE_SECONDS
                and entry.get("sid") == session_info.session_id
                and secrets.compare_digest(
                    CryptoUtils.hash_string(refresh, session_info.session_salt),
                    session_info.refresh_token_hash or "",
                )
            ):
                return access, refresh
        return None

    def _ip_scope_corroborates(self, recorded_ip: str, presented_ip: str) -> bool:
        if recorded_ip == presented_ip:
            return True
        import ipaddress

        try:
            rec = ipaddress.ip_address(recorded_ip)
            pres = ipaddress.ip_address(presented_ip)
        except ValueError:
            return False
        if rec.version != pres.version:
            return False
        sec = get_config().security
        prefix = (
            sec.REFRESH_CORROBORATION_PREFIX_V4
            if rec.version == 4
            else sec.REFRESH_CORROBORATION_PREFIX_V6
        )
        try:
            net = ipaddress.ip_network(f"{recorded_ip}/{prefix}", strict=False)
        except ValueError:
            return False
        return pres in net

    def _access_token_corroborates_session(
        self,
        access_token: str | None,
        session_info: SessionInfo,
        session_id: str,
        ip_address: str,
        device_fingerprint: str | None,
    ) -> bool:
        if not access_token:
            return False
        try:
            payload = security_manager.verify_jwt_token(
                access_token, device_fingerprint
            )
        except Exception:
            return False
        if not payload or payload.get("type") != "access":
            return False
        if payload.get("sid") != session_id:
            return False
        if session_info.status != SessionStatus.ACTIVE:
            return False
        if session_info.ip_address and not self._ip_scope_corroborates(
            session_info.ip_address, ip_address
        ):
            return False
        if (
            session_info.device_fingerprint
            and device_fingerprint != session_info.device_fingerprint
        ):
            return False
        return True

    async def _enforce_refresh_timeouts(
        self,
        session_id: str,
        session_info: SessionInfo,
        ip_address: str,
        idle_seconds: int | None,
    ) -> None:
        sec = get_config().security
        now_dt = datetime.now(UTC)
        try:
            created_dt = datetime.fromisoformat(session_info.created_at)
        except (ValueError, TypeError):
            created_dt = now_dt
        session_age = (now_dt - created_dt).total_seconds()
        if self._exceeds_absolute_timeout(session_info, now_dt):
            await self._expire_session_on_timeout(
                session_id,
                session_info,
                "absolute_timeout",
                session_age,
                ip_address,
                "Session expired (maximum lifetime reached). Please log in again.",
            )
        if idle_seconds is not None and idle_seconds > sec.SESSION_TIMEOUT_MINUTES * 60:
            await self._expire_session_on_timeout(
                session_id,
                session_info,
                "idle_timeout",
                idle_seconds,
                ip_address,
                "Session expired (inactivity timeout). Please log in again.",
            )

    async def _rotate_refreshed_tokens(
        self,
        session_id: str,
        session_info: SessionInfo,
        device_fingerprint: str | None,
        extra_claims: dict[str, Any] | None,
    ) -> tuple[str, str]:
        extra_claims = self._validated_extra_claims(extra_claims)
        if session_info.session_id != session_id:
            raise SessionCreationError("Session persistence unavailable")
        revision = self._capture_session_revision(session_info)
        session_info = deepcopy(session_info)
        old_access_hash = session_info.access_token_hash
        old_refresh_hash = session_info.refresh_token_hash
        await db.delete(f"access_token:{old_access_hash}")
        await db.delete(f"refresh_token:{old_refresh_hash}")
        user_id = session_info.user_id
        user_data = await db.get_user_safe(user_id)
        if not user_data:
            get_module_logger(__name__).error(
                f"CRITICAL: User not found during token refresh: {user_id}"
            )
            await self._revoke_session_locked(session_id, "user_data_inconsistency")
            raise AuthenticationError(
                "User account data inconsistent. Please contact administrator."
            )
        if not user_data.get("is_active", True):
            await self._revoke_session_locked(session_id, "account_disabled")
            raise AuthenticationError("Account disabled")
        user_roles = user_data.get("roles", ["user"])
        user_uuid = user_data.get("uuid")
        username = user_data.get("username", user_id)
        subject_identifier = user_uuid or username
        new_access_token_data = {
            "sub": subject_identifier,
            "username": username,
            "roles": user_roles,
            "type": "access",
            "sid": session_id,
            "dfp": device_fingerprint,
            "iat": int(time.time()),
            "jti": secrets.token_hex(16),
        }
        if extra_claims:
            new_access_token_data.update(extra_claims)
        new_refresh_token_data = {
            "sub": subject_identifier,
            "username": username,
            "type": "refresh",
            "sid": session_id,
            "dfp": device_fingerprint,
            "iat": int(time.time()),
            "jti": secrets.token_hex(16),
        }
        new_access_token = security_manager.create_jwt_token(
            new_access_token_data,
            timedelta(minutes=get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES),
        )
        new_refresh_token = security_manager.create_jwt_token(
            new_refresh_token_data,
            timedelta(days=get_config().security.REFRESH_TOKEN_EXPIRE_DAYS),
        )
        new_access_hash = CryptoUtils.hash_string(
            new_access_token, session_info.session_salt
        )
        new_refresh_hash = CryptoUtils.hash_string(
            new_refresh_token, session_info.session_salt
        )
        session_info.access_token_hash = new_access_hash
        session_info.refresh_token_hash = new_refresh_hash
        session_info.last_activity = datetime.now(UTC).isoformat()
        await self._publish_session(
            session_info, get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES, revision
        )
        await self._record_replay_grace(
            old_refresh_hash, new_access_token, new_refresh_token, session_id
        )
        return (new_access_token, new_refresh_token)

    async def refresh_tokens(
        self,
        refresh_token: str,
        ip_address: str,
        device_fingerprint: str | None = None,
        access_token: str | None = None,
        idle_seconds: int | None = None,
    ) -> tuple[str | None, str | None]:
        try:
            payload = security_manager.verify_jwt_token(
                refresh_token, device_fingerprint
            )
            if not payload or payload.get("type") != "refresh":
                get_module_logger(__name__).warning("Invalid or expired refresh token")
                raise AuthenticationError("Invalid refresh token. Please log in again.")
            session_id = payload.get("sid")
            if not session_id:
                get_module_logger(__name__).warning("Refresh token missing session ID")
                raise AuthenticationError(
                    "Malformed refresh token. Please log in again."
                )
            async with self._get_refresh_lock(session_id):
                session_info = await self._get_session(session_id, lock_held=True)
                if not session_info or session_info.status != SessionStatus.ACTIVE:
                    get_module_logger(__name__).warning(
                        f"Session not found or inactive: {session_id}"
                    )
                    raise AuthenticationError("Session expired. Please log in again.")
                await self._enforce_refresh_timeouts(
                    session_id, session_info, ip_address, idle_seconds
                )
                extra_claims = self._validated_extra_claims(session_info.extra_claims)
                token_hash = CryptoUtils.hash_string(
                    refresh_token, session_info.session_salt
                )
                if not secrets.compare_digest(
                    token_hash, session_info.refresh_token_hash or ""
                ):
                    corroborated = (
                        get_config().security.REFRESH_SOFT_DESYNC_RECOVERY
                        and self._access_token_corroborates_session(
                            access_token,
                            session_info,
                            session_id,
                            ip_address,
                            device_fingerprint,
                        )
                    )
                    if corroborated:
                        access_payload = await security_manager.validate_jwt_token(
                            access_token, "access"
                        )
                        corroborated = bool(
                            access_payload and access_payload.get("sid") == session_id
                        )
                    if not corroborated:
                        await self._revoke_session_locked(
                            session_id, "security_token_reuse"
                        )
                        raise AuthenticationError(
                            "Token security validation failed. Please log in again."
                        )
                    replayed = await self._replay_rotated_tokens(
                        token_hash, session_info
                    )
                    if replayed is not None:
                        return replayed
                    raise AuthenticationError(
                        "Session out of sync. Please retry or log in again."
                    )
                new_access_token, new_refresh_token = (
                    await self._rotate_refreshed_tokens(
                        session_id, session_info, device_fingerprint, extra_claims
                    )
                )
            get_module_logger(__name__).info(
                f"Refreshed tokens for session: {session_id}"
            )
            return (new_access_token, new_refresh_token)
        except AuthenticationError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"CRITICAL: Unexpected error during token refresh: {e}"
            )
            raise AuthenticationError(
                "Internal error during token refresh. Please try again or contact support."
            )

    async def _expire_session_on_timeout(
        self,
        session_id: str,
        session_info: "SessionInfo",
        reason: str,
        elapsed_seconds: float,
        ip_address: str,
        message: str,
    ) -> None:
        await self._revoke_session_locked(session_id, reason)
        try:
            await security_manager.log_security_event(
                severity="MEDIUM",
                event_type=f"session_{reason}",
                details={
                    "session_id": session_id,
                    "user_id": session_info.user_id,
                    "elapsed_seconds": int(elapsed_seconds),
                    "client_ip": ip_address,
                },
            )
        except Exception:  # noqa: BLE001
            get_module_logger(__name__).debug(
                "timeout audit event emit failed", exc_info=True
            )
        raise AuthenticationError(message)

    async def revoke_session(
        self, session_id: str, reason: str = "user_logout"
    ) -> bool:
        async with self._get_refresh_lock(session_id):
            return await self._revoke_session_locked(session_id, reason)

    @staticmethod
    async def _delete_session_key(key: str) -> bool:
        try:
            return await db.delete_confirmed(key) is True
        except Exception as error:
            get_module_logger(__name__).warning(
                "Session record deletion failed (%s)", type(error).__name__
            )
            return False

    async def _remove_session_records(self, session_info: SessionInfo) -> bool:
        keys = []
        if session_info.access_token_hash:
            keys.append(f"access_token:{session_info.access_token_hash}")
        if session_info.refresh_token_hash:
            keys.append(f"refresh_token:{session_info.refresh_token_hash}")

        confirmed = True
        for key in keys:
            if not await self._delete_session_key(key):
                confirmed = False
        return confirmed and await self._delete_session_key(
            f"session:{session_info.session_id}"
        )

    async def _revoke_session_locked(
        self, session_id: str, reason: str, *, observed: SessionInfo | None = None
    ) -> bool:
        try:
            if observed is None:
                session_info = await self._get_session(session_id, lock_held=True)
            else:
                (live,) = await db.mget_primary([f"session:{session_id}"])
                session_info = SessionInfo(**live) if live is not None else observed
                if (
                    session_info.user_id != observed.user_id
                    or session_info.session_salt != observed.session_salt
                    or session_info.created_at != observed.created_at
                ):
                    return False
            if session_info is None or session_info.session_id != session_id:
                return False

            session_info.status = SessionStatus.REVOKED
            cached = self.active_sessions.get(session_id)
            if cached is not None and cached.user_id == session_info.user_id:
                cached.status = SessionStatus.REVOKED
            if not await self._remove_session_records(session_info):
                return False
            try:
                await db.zrem(self._ACTIVE_SESSION_INDEX_KEY, session_id)
            except Exception as _idx_err:  # noqa: BLE001
                get_module_logger(__name__).debug(
                    f"active-session index zrem failed: {_idx_err}"
                )
            async with self._get_session_lock():
                self.active_sessions.pop(session_id, None)
                if session_info.user_id in self.user_sessions:
                    self.user_sessions[session_info.user_id].discard(session_id)

            get_module_logger(__name__).info(
                f"Revoked session {session_id} for user {session_info.user_id} (reason: {reason})"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to revoke session {session_id}: {e}"
            )
            return False

    async def revoke_other_user_sessions(
        self,
        user_id: str,
        keep_session_id: str,
        reason: str = "reauth_invalidates_prior",
    ) -> int:
        session_ids = list(self.user_sessions.get(user_id, set()))
        revoked = 0
        for sid in session_ids:
            if sid == keep_session_id:
                continue
            if await self.revoke_session(sid, reason):
                revoked += 1
        return revoked

    async def invalidate_session_immediately(
        self, session_id: str, reason: str = "security_event"
    ) -> bool:
        async with self._get_refresh_lock(session_id):
            session_info = await self._invalidate_session_locked(session_id, reason)
        if session_info is None:
            return False
        await self._log_suspicious_activity(
            session_id,
            "session_invalidated",
            {
                "reason": reason,
                "user_id": session_info.user_id,
                "ip_address": session_info.ip_address,
                "immediate": True,
            },
        )

        return True

    async def _invalidate_session_locked(
        self, session_id: str, reason: str
    ) -> SessionInfo | None:
        try:
            session_info = await self._get_session(session_id, lock_held=True)
            if session_info is None or session_info.session_id != session_id:
                return None

            session_info.status = SessionStatus.REVOKED
            try:
                await self._store_session(session_info)
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "Could not persist revoked status (%s)", type(exc).__name__
                )
            if not await self._remove_session_records(session_info):
                return None
            try:
                await db.zrem(self._ACTIVE_SESSION_INDEX_KEY, session_id)
            except Exception as _idx_err:  # noqa: BLE001
                get_module_logger(__name__).debug(
                    f"active-session index zrem failed: {_idx_err}"
                )
            async with self._get_session_lock():
                if session_info.user_id in self.user_sessions:
                    self.user_sessions[session_info.user_id].discard(session_id)

            await db.set(
                f"blacklisted_session:{session_id}",
                {"reason": reason, "timestamp": datetime.now(UTC).isoformat()},
                expire=86400,
            )

            get_module_logger(__name__).warning(
                f"Immediately invalidated session {session_id} for user {session_info.user_id} (reason: {reason})"
            )
            return session_info

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to immediately invalidate session {session_id}: {e}"
            )
            return None

    async def revoke_all_user_sessions(
        self, user_id: str, except_session: str | None = None, *, strict: bool = False
    ) -> int:
        if strict:
            return await self._revoke_persisted_user_sessions(user_id, except_session)
        try:
            revoked_count = 0
            user_session_ids = self.user_sessions.get(user_id, set()).copy()

            for session_id in user_session_ids:
                if session_id != except_session:
                    if await self.revoke_session(session_id, "admin_revoke_all"):
                        revoked_count += 1

            get_module_logger(__name__).info(
                f"Revoked {revoked_count} sessions for user {user_id}"
            )
            return revoked_count

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to revoke all sessions for user {user_id}: {e}"
            )
            return 0

    async def _revoke_persisted_user_sessions(
        self, user_id: str, except_session: str | None
    ) -> int:
        sessions = {
            session.session_id: session
            for session in self.active_sessions.values()
            if session.user_id == user_id
        }
        for session in await self.snapshot_sessions(strict=True, validate_records=True):
            if session.user_id == user_id:
                sessions[session.session_id] = session

        revoked = 0
        incomplete = False
        for session_id, observed in sessions.items():
            if session_id == except_session:
                continue
            async with self._get_refresh_lock(session_id):
                confirmed = await self._revoke_session_locked(
                    session_id, "admin_revoke_all", observed=observed
                )
            if confirmed:
                revoked += 1
            else:
                incomplete = True
        if incomplete:
            raise AuthenticationError("Session withdrawal could not be confirmed")
        return revoked

    async def get_user_sessions(self, user_id: str) -> list[SessionInfo]:
        try:
            session_ids = self.user_sessions.get(user_id, set())
            fetched = await asyncio.gather(
                *(self._get_session(sid) for sid in session_ids)
            )
            sessions = [s for s in fetched if s and s.status == SessionStatus.ACTIVE]

            return sessions

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to get sessions for user {user_id}: {e}"
            )
            return []

    async def get_session_statistics(self) -> dict[str, Any]:
        try:
            stored = await self.snapshot_sessions()
            total_sessions = len(stored)
            active = [s for s in stored if s.status == SessionStatus.ACTIVE]
            active_sessions = len(active)

            mobile_sessions = sum(1 for s in active if s.is_mobile)

            users_with_sessions = len({s.user_id for s in active if s.user_id})

            return {
                "total_sessions": total_sessions,
                "active_sessions": active_sessions,
                "mobile_sessions": mobile_sessions,
                "desktop_sessions": active_sessions - mobile_sessions,
                "users_with_sessions": users_with_sessions,
                "last_updated": datetime.now(UTC).isoformat(),
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get session statistics: {e}")
            return {}

    async def get_active_session_counts(self) -> dict[str, int]:
        now = datetime.now(UTC).timestamp()
        active_sessions = await db.zcard(self._ACTIVE_SESSION_INDEX_KEY) or 0
        last_24h = (
            await db.zcount(self._ACTIVE_SESSION_INDEX_KEY, now - 86400, now + 1) or 0
        )
        active_users = sum(1 for sids in self.user_sessions.values() if sids)
        return {
            "active_sessions": int(active_sessions),
            "active_users": int(active_users),
            "idle_sessions": 0,
            "inactive_sessions": 0,
            "last_24h_sessions": int(last_24h),
        }

    async def invalidate_session(self, session_id: str) -> bool:
        return await self.revoke_session(session_id, "manual_invalidation")

    async def get_session(self, session_id: str) -> SessionInfo | None:
        return await self._get_session(session_id)

    async def emergency_invalidate_all(self) -> bool:
        try:
            get_module_logger(__name__).warning("EMERGENCY: Invalidating all sessions")

            all_session_ids = list(self.active_sessions.keys())
            invalidated_ids = []

            for session_id in all_session_ids:
                try:
                    if await self.invalidate_session_immediately(
                        session_id, "emergency_invalidation"
                    ):
                        invalidated_ids.append(session_id)
                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to invalidate session {session_id}: {e}"
                    )

            async with self._get_session_lock():
                for session_id in invalidated_ids:
                    self.active_sessions.pop(session_id, None)
                self.elevated_sessions.clear()
                self.session_activity.clear()

            get_module_logger(__name__).warning(
                "EMERGENCY: Invalidated %s of %s sessions",
                len(invalidated_ids),
                len(all_session_ids),
            )
            return len(invalidated_ids) == len(all_session_ids)

        except Exception as e:
            get_module_logger(__name__).error(
                f"CRITICAL: Emergency session invalidation failed: {e}"
            )
            return False

    async def terminate_user_sessions(
        self, user_id: str, reason: str = "admin_termination"
    ) -> int:
        get_module_logger(__name__).info(
            f"Terminating all sessions for user {user_id} (reason: {reason})"
        )
        return await self.revoke_all_user_sessions(user_id)

    async def _load_existing_sessions(self):
        try:
            sessions = await self.snapshot_sessions(active_only=True, strict=True)
            async with self._get_session_lock():
                for session_info in sessions:
                    self.active_sessions.setdefault(
                        session_info.session_id, session_info
                    )
                    self.user_sessions.setdefault(session_info.user_id, set()).add(
                        session_info.session_id
                    )

            get_module_logger(__name__).info(
                f"Loaded {len(self.active_sessions)} existing sessions"
            )

            try:
                await db.delete(self._ACTIVE_SESSION_INDEX_KEY)
                for sid, sinfo in self.active_sessions.items():
                    try:
                        score = datetime.fromisoformat(sinfo.created_at).timestamp()
                    except (ValueError, TypeError):
                        score = datetime.now(UTC).timestamp()
                    await db.zadd(self._ACTIVE_SESSION_INDEX_KEY, sid, score)
            except Exception as _idx_err:  # noqa: BLE001
                get_module_logger(__name__).warning(
                    f"active-session index rebuild failed: {_idx_err}"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load existing sessions: {e}")

    async def snapshot_sessions(
        self,
        active_only: bool = False,
        *,
        strict: bool = False,
        validate_records: bool = False,
        scan_count: int = _SESSION_READ_BATCH_SIZE,
    ) -> list[SessionInfo]:
        sessions: list[SessionInfo] = []
        try:
            cursor = 0
            while True:
                cursor, batch_keys = await db.scan_primary(
                    cursor=cursor, match="session:*", count=scan_count
                )
                for start in range(0, len(batch_keys), _SESSION_READ_BATCH_SIZE):
                    sessions.extend(
                        await self._read_session_page(
                            batch_keys[start : start + _SESSION_READ_BATCH_SIZE],
                            active_only,
                            validate_records=validate_records,
                        )
                    )
                if cursor == 0:
                    break
        except Exception as e:
            if strict:
                raise
            get_module_logger(__name__).error(
                f"Failed to snapshot sessions from store: {e}"
            )
        return sessions

    async def _read_session_page(
        self, keys: list[str], active_only: bool, *, validate_records: bool = False
    ) -> list[SessionInfo]:
        values = await db.mget_primary(keys)
        sessions: list[SessionInfo] = []
        for key, data in zip(keys, values, strict=True):
            if data is None:
                continue
            try:
                session = SessionInfo(**data)
            except (TypeError, ValueError) as e:
                if validate_records:
                    raise AuthenticationError(
                        "Stored session could not be validated"
                    ) from e
                get_module_logger(__name__).warning(f"Skipping unloadable session: {e}")
                continue
            if key != f"session:{session.session_id}":
                if validate_records:
                    raise AuthenticationError(
                        "Stored session identity does not match its key"
                    )
                continue
            if not active_only or session.status == SessionStatus.ACTIVE:
                sessions.append(session)
        return sessions

    async def find_active_admin_session_for_ip(
        self, user_id: str, ip_address: str
    ) -> SessionInfo | None:
        best: SessionInfo | None = None
        for session_info in await self.snapshot_sessions(active_only=True):
            if session_info.user_id != user_id:
                continue
            if session_info.ip_address != ip_address:
                continue
            if best is None or (session_info.last_activity or "") > (
                best.last_activity or ""
            ):
                best = session_info
        return best

    def _capture_session_revision(
        self, session_info: SessionInfo
    ) -> _SessionCacheRevision:
        current = self.active_sessions.get(session_info.session_id)
        if current is None or current.status is not SessionStatus.ACTIVE:
            raise SessionCreationError("Session persistence unavailable")
        snapshot = asdict(current)
        if not sync_values_equal(snapshot, asdict(session_info)):
            raise SessionCreationError("Session persistence unavailable")
        return _SessionCacheRevision(current, snapshot)

    async def _store_token_indexes(
        self, session_info: SessionInfo, access_ttl_minutes: int
    ) -> bool:
        indexes = (
            (f"access_token:{session_info.access_token_hash}", access_ttl_minutes * 60),
            (
                f"refresh_token:{session_info.refresh_token_hash}",
                get_config().security.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
            ),
        )
        for key, ttl in indexes:
            if await db.set(key, session_info.session_id, expire=ttl) is not True:
                return False
        for key, _ in indexes:
            if await db.get(key) != session_info.session_id:
                return False
        return True

    async def _publish_session(
        self,
        session_info: SessionInfo,
        access_ttl_minutes: int,
        revision: _SessionCacheRevision | None = None,
    ) -> None:
        if revision is not None and not self._session_cache_matches(
            revision.previous,
            revision.snapshot,
            self.active_sessions.get(session_info.session_id),
        ):
            raise SessionCreationError("Session persistence unavailable")
        if (
            await self._store_token_indexes(session_info, access_ttl_minutes)
            is not True
        ):
            raise SessionCreationError("Session persistence unavailable")
        if await self._store_session(session_info, revision=revision) is not True:
            raise SessionCreationError("Session persistence unavailable")

    @staticmethod
    def _session_cache_matches(
        previous: SessionInfo | None,
        snapshot: dict | None,
        current: SessionInfo | None,
    ) -> bool:
        if previous is None:
            return current is None
        return current is previous and sync_values_equal(asdict(previous), snapshot)

    async def _store_session(
        self,
        session_info: SessionInfo,
        *,
        revision: _SessionCacheRevision | None = None,
    ) -> bool:
        try:
            candidate = deepcopy(session_info)
            session_id = candidate.session_id
            previous = (
                revision.previous
                if revision is not None
                else self.active_sessions.get(session_id)
            )
            snapshot = (
                revision.snapshot
                if revision is not None
                else (asdict(previous) if previous is not None else None)
            )
            if not self._session_cache_matches(
                previous, snapshot, self.active_sessions.get(session_id)
            ):
                get_module_logger(__name__).warning(
                    "Session cache changed before persistence"
                )
                return False
            if previous is not None:
                if (
                    candidate.status is SessionStatus.ACTIVE
                    and previous.status is not SessionStatus.ACTIVE
                ):
                    get_module_logger(__name__).warning("Session reactivation refused")
                    return False
                lineage = ("user_id", "session_salt", "created_at")
                if not sync_values_equal(
                    [getattr(candidate, name) for name in lineage],
                    [getattr(previous, name) for name in lineage],
                ):
                    get_module_logger(__name__).warning(
                        "Session ownership change refused"
                    )
                    return False
            key = f"session:{session_id}"
            session_dict = asdict(candidate)
            session_dict["status"] = candidate.status.value
            if (
                await db.set(
                    key,
                    session_dict,
                    expire=get_config().security.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
                )
                is not True
            ):
                get_module_logger(__name__).warning("Session write not acknowledged")
                return False
            if not sync_values_equal(await db.get(key), session_dict):
                get_module_logger(__name__).warning("Session readback mismatch")
                return False
            async with self._get_session_lock():
                if not self._session_cache_matches(
                    previous, snapshot, self.active_sessions.get(session_id)
                ):
                    get_module_logger(__name__).warning(
                        "Session cache changed during persistence"
                    )
                    return False
                if previous is None:
                    self.active_sessions[session_id] = candidate
                else:
                    for field in fields(candidate):
                        setattr(previous, field.name, getattr(candidate, field.name))
            return True
        except Exception as exc:
            get_module_logger(__name__).error(
                "Session persistence failed (%s)", type(exc).__name__
            )
            raise

    async def _get_session(
        self, session_id: str, *, lock_held: bool = False
    ) -> SessionInfo | None:
        try:
            cached = self.active_sessions.get(session_id)
            if cached is not None:
                return cached
            if lock_held:
                return await self._load_session_locked(session_id)
            async with self._get_refresh_lock(session_id):
                return await self._load_session_locked(session_id)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to get session {session_id}: {e}"
            )
            return None

    async def _load_session_locked(self, session_id: str) -> SessionInfo | None:
        cached = self.active_sessions.get(session_id)
        if cached is not None:
            return cached
        data = await db.get(f"session:{session_id}")
        if not data:
            return None
        session = SessionInfo(**data)
        if session.session_id != session_id:
            return None
        async with self._get_session_lock():
            return self.active_sessions.setdefault(session_id, session)

    async def _enforce_session_limits(self, user_id: str, user_roles: list[str]):
        try:
            primary_role = self._get_primary_role(user_roles)
            limit = self.session_limits.get(primary_role, 5)

            current_sessions = len(self.user_sessions.get(user_id, set()))

            if current_sessions >= limit:
                user_session_ids = list(self.user_sessions.get(user_id, set()))
                if user_session_ids:
                    session_times = []
                    for sid in user_session_ids:
                        session_info = await self._get_session(sid)
                        if session_info:
                            session_times.append((sid, session_info.created_at))

                    session_times.sort(key=lambda x: x[1])
                    oldest_session_id = session_times[0][0]

                    await self.revoke_session(
                        oldest_session_id, "concurrent_limit_exceeded"
                    )
                    get_module_logger(__name__).info(
                        f"Revoked oldest session for user {user_id} due to limit ({limit})"
                    )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to enforce session limits for user {user_id}: {e}"
            )

    def _get_primary_role(self, roles: list[str]) -> str:
        role_priority = ["admin", "operator", "user", "viewer"]
        for role in role_priority:
            if role in roles:
                return role
        return "user"

    def _is_mobile_device(self, user_agent: str) -> bool:
        mobile_patterns = ["mobile", "android", "iphone", "ipad", "tablet"]
        user_agent_lower = user_agent.lower()
        return any(pattern in user_agent_lower for pattern in mobile_patterns)

    def _validate_ip_change(self, old_ip: str, new_ip: str) -> bool:
        if old_ip == new_ip:
            return True

        try:
            import ipaddress

            try:
                _ = ipaddress.IPv4Address(old_ip)
                _ = ipaddress.IPv4Address(new_ip)
            except ipaddress.AddressValueError:
                try:
                    _ = ipaddress.IPv6Address(old_ip)
                    _ = ipaddress.IPv6Address(new_ip)
                except ipaddress.AddressValueError as e:
                    get_module_logger(__name__).error(
                        f"Invalid IP address format in validation: {old_ip} -> {new_ip}: {e}"
                    )
                    return False

            if old_ip == new_ip:
                return True

            get_module_logger(__name__).warning(
                f"SECURITY: Session IP change detected and REJECTED: {old_ip} -> {new_ip}. "
                f"User must re-authenticate. This prevents session hijacking attacks."
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"IP validation error: {old_ip} -> {new_ip}: {e}"
            )
            return False

    async def _update_session_activity(
        self, session_id: str, ip_address: str, access_hash: str
    ) -> None:
        try:
            async with self._get_refresh_lock(session_id):
                session_info = self.active_sessions.get(session_id)
                if (
                    session_info
                    and session_info.status is SessionStatus.ACTIVE
                    and secrets.compare_digest(
                        access_hash, session_info.access_token_hash or ""
                    )
                ):
                    session_info = deepcopy(session_info)
                    session_info.last_activity = datetime.now(UTC).isoformat()
                    session_info.ip_address = ip_address
                    await self._store_session(session_info)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to update session activity {session_id}: {e}"
            )

    async def _log_suspicious_activity(
        self, session_id: str, activity_type: str, details: dict[str, Any]
    ):
        try:
            from ...security.monitor import security_monitor

            session_info = await self._get_session(session_id)
            if session_info:
                await security_monitor.record_threat(
                    threat_type=f"session_{activity_type}",
                    source_ip=details.get("new_ip", session_info.ip_address),
                    details={
                        "session_id": session_id,
                        "user_id": session_info.user_id,
                        **details,
                    },
                )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to log suspicious activity for session {session_id}: {e}"
            )

    async def _session_cleanup_loop(self):
        try:
            while True:
                await asyncio.sleep(300)
                await self._cleanup_expired_sessions()

        except asyncio.CancelledError:
            get_module_logger(__name__).info("Session cleanup loop cancelled")
        except Exception as e:
            get_module_logger(__name__).error(f"Session cleanup loop error: {e}")

    def _absolute_timeout_seconds(self, session_info) -> int:
        is_setup_session = bool(
            session_info.extra_claims
            and session_info.extra_claims.get("setup_session") is True
        )
        if is_setup_session:
            return 86400
        return get_config().security.SESSION_ABSOLUTE_TIMEOUT_SECONDS

    def _exceeds_absolute_timeout(self, session_info, now: datetime) -> bool:
        try:
            created_dt = datetime.fromisoformat(session_info.created_at)
        except (ValueError, TypeError):
            return False
        return (now - created_dt).total_seconds() > self._absolute_timeout_seconds(
            session_info
        )

    async def _cleanup_expired_sessions(self):
        try:
            now = datetime.now(UTC)
            expired_sessions: list[tuple[str, str]] = []

            async with self._get_session_lock():
                active_sessions_snapshot = dict(self.active_sessions)

            for session_id, session_info in active_sessions_snapshot.items():
                expires_at = datetime.fromisoformat(
                    session_info.expires_at.replace("Z", "+00:00")
                )
                if now > expires_at:
                    expired_sessions.append((session_id, "expired"))
                elif self._exceeds_absolute_timeout(session_info, now):
                    expired_sessions.append((session_id, "absolute_timeout"))

            for session_id, reason in expired_sessions:
                await self.revoke_session(session_id, reason)

            if expired_sessions:
                get_module_logger(__name__).info(
                    f"Cleaned up {len(expired_sessions)} expired sessions"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Session cleanup error: {e}")

    def _get_operation_risk_level(self, operation_type: str) -> str:
        risk_map = {
            "read": "low",
            "write": "medium",
            "delete": "high",
            "admin": "high",
            "security_change": "critical",
            "financial": "critical",
            "user_management": "high",
            "system_config": "critical",
        }
        return risk_map.get(operation_type.lower(), "low")


session_manager = EnhancedSessionManager()
