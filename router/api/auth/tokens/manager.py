#!/usr/bin/env python3

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from fastapi import Request
from jwt.exceptions import InvalidTokenError

from ...core.config import get_config
from ...core.exceptions import AuthenticationError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from ..models import TokenResponse, User, UserInfo

TOKEN_TYP_HEADERS = {"access": "at+jwt", "refresh": "gadnet-refresh+jwt"}
_TYPED_HEADERS = {v: k for k, v in TOKEN_TYP_HEADERS.items()}


def token_kind_ok(token: str, payload: dict[str, Any], expected: str | None) -> bool:
    kind = payload.get("type", "access")
    if expected is not None and kind != expected:
        return False
    try:
        typ = jwt.get_unverified_header(token).get("typ")
    except InvalidTokenError:
        return False
    header_kind = _TYPED_HEADERS.get(str(typ).lower()) if typ else None
    if header_kind is not None:
        return header_kind == kind
    return typ is None or str(typ).upper() == "JWT"


class TokenManager:

    def __init__(self):
        get_module_logger(__name__).debug("Initializing TokenManager")
        self._blacklist_cache = set()
        self._blacklist_last_sync = datetime.now(UTC)

    async def create_tokens(
        self,
        user: User,
        request: Request | None = None,
        extra_claims: dict[str, Any] | None = None,
        access_token_ttl_minutes: int | None = None,
    ) -> TokenResponse:
        try:
            from ..session import session_manager

            ip_address = "127.0.0.1"
            user_agent = "Unknown"
            device_fingerprint = None
            device_name = None

            if request:
                ip_address = get_client_ip(request)
                user_agent = request.headers.get("user-agent", "Unknown")
                device_fingerprint = request.headers.get("x-device-fingerprint")
                device_name = request.headers.get("x-device-name")

            get_module_logger(__name__).debug(
                f"Creating tokens for user {user.username} from {ip_address}"
            )

            access_token, refresh_token, session_info = (
                await session_manager.create_session(
                    user_id=user.username,
                    user_roles=user.roles,
                    device_fingerprint=device_fingerprint,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    device_name=device_name,
                    extra_claims=extra_claims,
                    user_uuid=user.uuid,
                    access_token_ttl_minutes=access_token_ttl_minutes,
                )
            )

            get_module_logger(__name__).info(
                f"Successfully created enhanced session for user {user.username}: {session_info.session_id}"
            )

            effective_ttl_minutes = (
                access_token_ttl_minutes
                or get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES
            )
            return TokenResponse(
                access_token=access_token,
                refresh_token=refresh_token,
                token_type="bearer",
                expires_in=effective_ttl_minutes * 60,
                user=UserInfo(
                    username=user.username,
                    roles=user.roles,
                    email=user.email,
                    is_active=user.is_active,
                ),
            )

        except Exception as session_error:
            get_module_logger(__name__).critical(
                f"Enhanced session creation failed for {user.username}: {session_error}"
            )

            raise AuthenticationError("Authentication system temporarily unavailable")

    async def refresh_tokens(
        self, refresh_token: str, request: Request | None = None
    ) -> TokenResponse | None:
        try:
            from ...security.manager import security_manager

            get_module_logger(__name__).debug("Attempting to refresh tokens")

            payload = security_manager.verify_jwt_token(refresh_token)
            if not payload or payload.get("type") != "refresh":
                get_module_logger(__name__).warning("Invalid refresh token provided")
                return None

            username = payload.get("sub")
            if not username:
                get_module_logger(__name__).warning("Refresh token missing username")
                return None

            from ...core.database import db

            user_data = await db.get_user_safe(username)
            if not user_data:
                get_module_logger(__name__).warning(
                    f"User not found for refresh: {username}"
                )
                return None

            user = User(**user_data)
            if not user.is_active:
                get_module_logger(__name__).warning(
                    f"Inactive user attempted token refresh: {username}"
                )
                return None

            try:
                await self.blacklist_token(refresh_token, reason="rotation")
            except Exception as bl_err:
                get_module_logger(__name__).warning(
                    f"Refresh-token rotation blacklist failed: {bl_err}"
                )

            get_module_logger(__name__).info(f"Refreshing tokens for user: {username}")
            return await self.create_tokens(user, request)

        except Exception as e:
            get_module_logger(__name__).error(f"Token refresh error: {e}")
            return None

    async def validate_token(
        self, token: str, required_type: str = "access"
    ) -> dict[str, Any] | None:
        try:
            if not token:
                return None

            payload = self.verify_token(token)
            if not payload:
                get_module_logger(__name__).debug("Token verification failed")
                return None

            token_type = payload.get("type", "access")
            if token_type != required_type:
                get_module_logger(__name__).warning(
                    f"Token type mismatch: expected {required_type}, got {token_type}"
                )
                return None

            is_revoked = await self.is_token_revoked(token)
            if is_revoked:
                get_module_logger(__name__).warning(
                    f"Token validation failed: token is revoked for user {payload.get('sub')}"
                )
                return None

            is_blacklisted = await self.is_token_blacklisted(token)
            if is_blacklisted:
                get_module_logger(__name__).warning(
                    f"Token validation failed: token is blacklisted for user {payload.get('sub')}"
                )
                return None

            if required_type == "access" and not await self._validate_access_account(
                payload
            ):
                return None

            get_module_logger(__name__).debug(
                f"Token validation successful for user: {payload.get('sub')}"
            )
            return payload

        except Exception as e:
            get_module_logger(__name__).error(f"Token validation error: {e}")
            return None

    async def _validate_access_account(self, payload: dict[str, Any]) -> bool:
        sub = payload.get("sub")
        if not sub:
            return True

        from ...core.database import db

        user_data = await db.get_user_safe(sub)
        if not user_data:
            get_module_logger(__name__).warning(
                f"Token validation failed: user {sub} not found"
            )
            return False

        user = User(**user_data)
        if not user.is_active:
            get_module_logger(__name__).warning(
                f"Token validation failed: user {sub} is inactive"
            )
            return False

        if hasattr(user, "roles") and user.roles is not None:
            payload["roles"] = list(user.roles)

        username = user_data.get("username") or sub
        blacklist = await db.get(f"user_token_blacklist:{username}")
        if blacklist:
            blacklisted_at_raw = (
                blacklist.get("blacklisted_at") if isinstance(blacklist, dict) else None
            )
            token_iat = payload.get("iat")
            reject = True
            if blacklisted_at_raw is not None and token_iat is not None:
                try:
                    blacklisted_at = datetime.fromisoformat(blacklisted_at_raw)
                    iat_dt = datetime.fromtimestamp(int(token_iat), tz=UTC)
                    reject = iat_dt <= blacklisted_at
                except (ValueError, TypeError, OSError):
                    reject = True
            if reject:
                get_module_logger(__name__).warning(
                    f"Token validation failed: user {username} is "
                    "in the user-level revocation blacklist"
                )
                return False

        sid = payload.get("sid")
        if sid:
            from ..session import session_manager
            from ..session.manager import SessionStatus

            session = await session_manager.get_session(sid)
            if session is None or session.status is not SessionStatus.ACTIVE:
                get_module_logger(__name__).warning(
                    "Token validation failed: session %s is unavailable",
                    sid,
                )
                return False
        return True

    async def revoke_token(self, token: str) -> bool:
        try:
            from ...core.database import db
            from ...security.manager import security_manager

            payload = security_manager.verify_jwt_token(token)
            if not payload:
                get_module_logger(__name__).warning("Cannot revoke invalid token")
                return False

            token_exp = payload.get("exp", 0)
            current_time = datetime.now(UTC).timestamp()
            ttl = max(0, int(token_exp - current_time))

            if ttl > 0:
                try:
                    await db.set(
                        f"revoked_token:{token}",
                        {"revoked_at": current_time},
                        expire=ttl,
                    )
                    get_module_logger(__name__).info(
                        f"Token revoked for user: {payload.get('sub')}"
                    )
                    return True
                except Exception as db_error:
                    get_module_logger(__name__).error(
                        f"Database error during token revocation: {db_error}"
                    )

                    try:
                        session_id = payload.get("sid")
                        if session_id:
                            from ..session import session_manager

                            session_invalidated = (
                                await session_manager.invalidate_session(session_id)
                            )
                            if session_invalidated:
                                get_module_logger(__name__).warning(
                                    f"Token revocation via session invalidation for user: {payload.get('sub')}"
                                )
                                return True

                        from ...security.manager import security_manager

                        in_memory_revoked = (
                            await security_manager.add_to_memory_blacklist(token, ttl)
                        )
                        if in_memory_revoked:
                            get_module_logger(__name__).warning(
                                f"Token revoked to in-memory blacklist for user: {payload.get('sub')}"
                            )
                            return True

                    except Exception as fallback_error:
                        get_module_logger(__name__).critical(
                            f"All token revocation methods failed for user {payload.get('sub')}: {fallback_error}"
                        )

                    get_module_logger(__name__).critical(
                        f"SECURITY ALERT: Token revocation completely failed for user {payload.get('sub')} - token may still be valid"
                    )
                    return False
            else:
                get_module_logger(__name__).debug(
                    "Token already expired, no need to revoke"
                )
                return True

        except Exception as e:
            get_module_logger(__name__).error(f"Token revocation error: {e}")
            return False

    async def is_token_revoked(self, token: str) -> bool:
        try:
            from ...core.database import db
            from ...security.manager import security_manager

            try:
                revocation_data = await db.get(f"revoked_token:{token}")
                if revocation_data is not None:
                    return True
            except Exception as db_error:
                get_module_logger(__name__).warning(
                    f"Database error during revocation check: {db_error}"
                )

            try:
                is_blacklisted = await security_manager.is_token_in_memory_blacklist(
                    token
                )
                if is_blacklisted:
                    return True
            except Exception as memory_error:
                get_module_logger(__name__).warning(
                    f"Memory blacklist check error: {memory_error}"
                )

            try:
                is_global_revoked = await self.is_global_revocation_active()
                if is_global_revoked:
                    return True
            except Exception as global_error:
                get_module_logger(__name__).warning(
                    f"Global revocation check error: {global_error}"
                )

            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Token revocation check system error: {e}"
            )
            return True

    async def emergency_invalidate_all_sessions(
        self, reason: str = "Security emergency"
    ) -> bool:
        try:
            from ...core.database import db
            from ...security.manager import security_manager
            from ..session import session_manager

            get_module_logger(__name__).critical(
                f"EMERGENCY SESSION INVALIDATION: {reason}"
            )

            await security_manager.log_security_event(
                severity="CRITICAL",
                event_type="emergency_session_invalidation",
                details={
                    "reason": reason,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "initiated_by": "system",
                },
            )

            success = await session_manager.emergency_invalidate_all()

            current_time = datetime.now(UTC).timestamp()
            await db.set(
                "global_token_revocation",
                {"revoked_at": current_time, "reason": reason},
                expire=86400 * 7,
            )

            get_module_logger(__name__).critical(
                f"Emergency invalidation completed. Success: {success}"
            )
            return success

        except Exception as e:
            get_module_logger(__name__).error(
                f"Emergency session invalidation failed: {e}"
            )
            return False

    async def is_global_revocation_active(self) -> bool:
        try:
            from ...core.database import db

            global_revocation = await db.get("global_token_revocation")
            return global_revocation is not None

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to check global revocation status: {e}"
            )
            return True

    async def create_logout_endpoint_handler(
        self, token: str, request: Request | None = None
    ) -> dict[str, Any]:
        try:
            from ...security.manager import security_manager
            from ..session import session_manager

            result = {
                "success": False,
                "message": "Logout failed",
                "sessions_invalidated": 0,
                "tokens_revoked": 0,
            }

            payload = await self.validate_token(token, "access")
            if not payload:
                result["message"] = "Invalid token"
                return result

            user_id = payload.get("sub")
            session_id = payload.get("sid")

            if not user_id:
                result["message"] = "Invalid token payload"
                return result

            client_ip = get_client_ip(request) if request else "unknown"
            await security_manager.log_security_event(
                severity="LOW",
                event_type="user_logout_initiated",
                details={
                    "user_id": user_id,
                    "client_ip": client_ip,
                    "session_id": session_id,
                },
            )

            token_revoked = await self.revoke_token(token)
            if token_revoked:
                result["tokens_revoked"] += 1

            if session_id:
                session_invalidated = await session_manager.invalidate_session(
                    session_id
                )
                if session_invalidated:
                    result["sessions_invalidated"] += 1

            await self._reset_logout_certificate_verification(
                payload.get("certificate_serial"), client_ip if request else None
            )

            result["success"] = True
            result["message"] = "Logout successful"

            get_module_logger(__name__).info(
                f"User {user_id} logged out successfully from {client_ip}"
            )
            return result

        except Exception as e:
            get_module_logger(__name__).error(f"Logout handler error: {e}")
            return {
                "success": False,
                "message": "Logout service error",
                "sessions_invalidated": 0,
                "tokens_revoked": 0,
            }

    @staticmethod
    async def _reset_logout_certificate_verification(
        certificate_serial: str | None, client_ip: str | None
    ) -> None:
        if not (certificate_serial or client_ip):
            return
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            serial = certificate_serial
            if not serial and client_ip:
                serial = await cert_ip_binding_manager.get_certificate_for_ip(client_ip)
            if serial:
                await cert_ip_binding_manager.reset_2fa_verified(str(serial))
                get_module_logger(__name__).info(
                    "2FA verification reset on logout for cert:%s...", str(serial)[:16]
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Failed to reset 2FA on logout: %s", exc
            )

    def create_token(
        self, data: dict[str, Any], expires_delta: timedelta | None = None
    ) -> str:
        try:
            if expires_delta is None:
                try:
                    minutes = int(get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES)
                except (TypeError, ValueError):
                    minutes = 30
                expires_delta = timedelta(minutes=minutes)

            to_encode = data.copy()
            for key, value in to_encode.items():
                if isinstance(value, datetime):
                    to_encode[key] = value.isoformat()
            expire = datetime.now(UTC) + expires_delta
            security_cfg = get_config().security
            to_encode.update(
                {
                    "exp": expire,
                    "iat": datetime.now(UTC),
                    "type": data.get("type", "access"),
                    "aud": security_cfg.JWT_AUDIENCE,
                    "iss": security_cfg.JWT_ISSUER,
                    "jti": data.get("jti") or secrets.token_urlsafe(16),
                }
            )

            if "device_fingerprint" in data:
                to_encode["dfp"] = data["device_fingerprint"]

            typ = TOKEN_TYP_HEADERS.get(str(to_encode["type"]))
            encoded_jwt = jwt.encode(
                to_encode,
                security_cfg.JWT_SECRET_KEY,
                algorithm=security_cfg.JWT_ALGORITHM,
                headers={"typ": typ} if typ else None,
            )

            get_module_logger(__name__).debug(
                f"Created JWT token for user: {data.get('sub', 'unknown')}"
            )
            return encoded_jwt

        except Exception as e:
            get_module_logger(__name__).error(f"JWT token creation error: {e}")
            raise AuthenticationError(f"Failed to create token: {e!s}")

    def verify_token(
        self,
        token: str,
        device_fingerprint: str | None = None,
        expected_type: str | None = None,
    ) -> dict[str, Any] | None:
        try:
            if not token:
                return None

            security_cfg = get_config().security
            payload = jwt.decode(
                token,
                security_cfg.JWT_SECRET_KEY,
                algorithms=[security_cfg.JWT_ALGORITHM],
                audience=security_cfg.JWT_AUDIENCE,
                issuer=security_cfg.JWT_ISSUER,
                options={"require": ["exp", "iat", "aud", "iss"]},
            )

            if not token_kind_ok(token, payload, expected_type):
                get_module_logger(__name__).warning(
                    f"Token kind rejected (expected {expected_type or 'any'}, "
                    f"claim {payload.get('type', 'access')})"
                )
                return None

            if device_fingerprint:
                token_dfp = payload.get("dfp") or payload.get("device_fingerprint")
                if token_dfp and not secrets.compare_digest(
                    token_dfp, device_fingerprint
                ):
                    get_module_logger(__name__).warning(
                        f"Device fingerprint mismatch for user: {payload.get('sub')}"
                    )
                    return None

            get_module_logger(__name__).debug(
                f"Token verified for user: {payload.get('sub')}"
            )
            return payload

        except InvalidTokenError as e:
            get_module_logger(__name__).debug(f"JWT verification failed: {e}")
            return None
        except Exception as e:
            get_module_logger(__name__).error(f"Token verification error: {e}")
            return None

    def refresh_token(self, refresh_token: str) -> dict[str, str] | None:
        try:
            payload = self.verify_token(refresh_token)
            if not payload or payload.get("type") != "refresh":
                get_module_logger(__name__).warning(
                    "Invalid or non-refresh token provided"
                )
                return None

            username = payload.get("sub")
            if not username:
                return None

            new_access_data = {
                "sub": username,
                "roles": payload.get("roles", []),
                "type": "access",
            }
            new_access_token = self.create_token(new_access_data)

            new_refresh_data = {"sub": username, "type": "refresh"}
            try:
                refresh_days = int(get_config().security.REFRESH_TOKEN_EXPIRE_DAYS or 7)
            except (TypeError, ValueError):
                refresh_days = 7
            new_refresh_token = self.create_token(
                new_refresh_data, timedelta(days=refresh_days)
            )

            try:
                import asyncio

                loop = asyncio.get_event_loop()
                if loop.is_running():
                    loop.create_task(
                        self.blacklist_token(refresh_token, reason="rotation")
                    )
                else:
                    asyncio.run(self.blacklist_token(refresh_token, reason="rotation"))
            except Exception as bl_err:
                get_module_logger(__name__).warning(
                    f"Refresh-token rotation blacklist failed (sync path): {bl_err}"
                )

            get_module_logger(__name__).info(f"Tokens refreshed for user: {username}")
            return {
                "access_token": new_access_token,
                "refresh_token": new_refresh_token,
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Token refresh error: {e}")
            return None

    async def blacklist_token(self, token: str, reason: str = "manual") -> bool:
        try:
            from ...core.database import db

            payload = self.verify_token(token)
            if not payload:
                get_module_logger(__name__).warning("Cannot blacklist invalid token")
                return False

            jti = payload.get("jti")
            exp = payload.get("exp")
            username = payload.get("sub")

            if not jti:
                import hashlib

                jti = hashlib.sha256(token.encode()).hexdigest()[:16]

            ttl = exp - int(datetime.now(UTC).timestamp()) if exp else 3600

            if ttl <= 0:
                get_module_logger(__name__).debug(
                    "Token already expired, no need to blacklist"
                )
                return True

            blacklist_key = f"token_blacklist:{jti}"
            blacklist_data = {
                "username": username,
                "reason": reason,
                "blacklisted_at": datetime.now(UTC).isoformat(),
                "expires": exp,
            }

            await db.set(blacklist_key, blacklist_data, expire=ttl)

            self._blacklist_cache.add(jti)

            get_module_logger(__name__).warning(
                f"Token blacklisted for user {username}: {reason}"
            )

            from ..session import session_manager

            if username:
                await session_manager.terminate_user_sessions(
                    username, reason=f"token_blacklisted:{reason}"
                )

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to blacklist token: {e}")
            return False

    async def is_token_blacklisted(self, token: str) -> bool:
        try:
            payload = self.verify_token(token)
            if not payload:
                return False

            jti = payload.get("jti")
            if not jti:
                import hashlib

                jti = hashlib.sha256(token.encode()).hexdigest()[:16]

            if jti in self._blacklist_cache:
                return True

            if (datetime.now(UTC) - self._blacklist_last_sync).total_seconds() > 60:
                await self._sync_blacklist_cache()
                if jti in self._blacklist_cache:
                    return True

            from ...core.database import db

            blacklist_key = f"token_blacklist:{jti}"
            blacklist_data = await db.get(blacklist_key)

            if blacklist_data:
                self._blacklist_cache.add(jti)
                return True

            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking token blacklist: {e}")
            return True

    async def _sync_blacklist_cache(self) -> None:
        try:
            from ...core.database import db

            blacklist_keys = await db.keys("token_blacklist:*")

            self._blacklist_cache.clear()

            for key in blacklist_keys:
                jti = key.replace("token_blacklist:", "")
                self._blacklist_cache.add(jti)

            self._blacklist_last_sync = datetime.now(UTC)
            get_module_logger(__name__).debug(
                f"Synced blacklist cache: {len(self._blacklist_cache)} tokens"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to sync blacklist cache: {e}")

    async def revoke_all_user_tokens(
        self, username: str, reason: str = "security"
    ) -> int:
        try:
            from ...core.database import db
            from ..session import session_manager

            terminated = await session_manager.terminate_user_sessions(
                username, reason=f"all_tokens_revoked:{reason}"
            )

            user_blacklist_key = f"user_token_blacklist:{username}"
            await db.set(
                user_blacklist_key,
                {"reason": reason, "blacklisted_at": datetime.now(UTC).isoformat()},
                expire=86400,
            )

            get_module_logger(__name__).warning(
                f"Revoked all tokens for user {username}: {reason}"
            )
            return terminated

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to revoke user tokens: {e}")
            return 0


def create_access_token(
    data: dict[str, Any], expires_delta: timedelta | None = None
) -> str:
    return token_manager.create_token(data, expires_delta)


def verify_access_token(token: str) -> dict[str, Any] | None:
    return token_manager.verify_token(token, expected_type="access")


token_manager = TokenManager()
