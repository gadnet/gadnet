#!/usr/bin/env python3

import hashlib
import hmac
import secrets
import time

from fastapi import HTTPException, Request, status
from starlette.requests import ClientDisconnect

from ....core.config import _get_system_value
from ..body_size import decode_request_json, is_json_content_type


def csrf_tokens_match(a: str | None, b: str | None) -> bool:
    return hmac.compare_digest((a or "").encode(), (b or "").encode())


async def read_json_csrf_token(request: Request) -> str:
    if not is_json_content_type(request.headers.get("content-type", "")):
        return ""
    try:
        body = await request.body()
        data = decode_request_json(body) if body else None
    except (ValueError, RecursionError, ClientDisconnect):
        return ""
    token = data.get("csrf_token") if isinstance(data, dict) else None
    return token if isinstance(token, str) and token.isascii() else ""


def _get_db():
    from ....core.database import db

    return db


def _get_module_logger(name):
    from ...logging import get_module_logger

    return get_module_logger(name)


class CSRFTokenManager:

    TOKEN_LIFETIME = 3600
    RATE_LIMIT_WINDOW = _get_system_value("CSRF_RATE_LIMIT_WINDOW", 60, int)
    RATE_LIMIT_MAX = _get_system_value("CSRF_RATE_LIMIT_MAX", 60, int)
    TOKEN_LENGTH = 43

    @classmethod
    async def generate_token(
        cls,
        client_ip: str,
        user_agent: str | None = None,
        portal_type: str = "https",
        additional_entropy: bytes | None = None,
        store_in_redis: bool = True,
    ) -> str:
        logger = _get_module_logger(__name__)

        primary_entropy = secrets.token_bytes(32)
        time_entropy = int(time.time_ns()).to_bytes(8, "big")
        ip_entropy = client_ip.encode()[:8].ljust(8, b"\x00")

        combined_entropy = primary_entropy + time_entropy + ip_entropy
        if additional_entropy:
            combined_entropy += additional_entropy

        token = secrets.token_urlsafe(32)

        if store_in_redis:
            try:
                db = _get_db()
                if not await cls._check_rate_limit(client_ip):
                    return token

                token_key = f"csrf_token:{token}"
                token_data = {
                    "created_at": time.time(),
                    "token": token,
                    "version": 2,
                    "client_ip": client_ip,
                    "user_agent_hash": (
                        cls._hash_user_agent(user_agent) if user_agent else "unknown"
                    ),
                    "portal_type": portal_type,
                    "entropy_quality": len(combined_entropy),
                }

                await db.set(token_key, token_data, expire=cls.TOKEN_LIFETIME)
                logger.debug(f"CSRF token generated for {client_ip} via {portal_type}")
            except Exception as e:
                logger.warning(f"Could not store CSRF token in Redis: {e}")
        else:
            logger.debug(
                f"CSRF token generated for {client_ip} via {portal_type} (no Redis storage)"
            )

        return token

    @classmethod
    async def validate_token(
        cls, token: str, cookie_token: str, check_redis: bool = True
    ) -> tuple[bool, str]:
        format_valid = True
        match_valid = True
        redis_valid = True
        expiry_valid = True

        match_valid = csrf_tokens_match(token, cookie_token)

        tokens_present = bool(token and token.strip()) and bool(
            cookie_token and cookie_token.strip()
        )
        if not tokens_present:
            format_valid = False

        if check_redis:
            db = _get_db()
            token_key = f"csrf_token:{token}" if token else "csrf_token:dummy"
            try:
                token_data = await db.get(token_key)
            except Exception as redis_err:
                logger = _get_module_logger(__name__)
                logger.error(
                    f"CSRF Redis lookup failed for token key {token_key!r}: "
                    f"{type(redis_err).__name__}: {redis_err}"
                )
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=("CSRF protection store unavailable - request denied"),
                ) from redis_err

            if not token_data:
                redis_valid = False
            elif isinstance(token_data, dict):
                created_at = token_data.get("created_at", 0)
                if time.time() - created_at > cls.TOKEN_LIFETIME:
                    expiry_valid = False
                    if token:
                        try:
                            await db.delete(token_key)
                        except Exception as redis_del_err:
                            _get_module_logger(__name__).warning(
                                "CSRF Redis cleanup of expired token failed: "
                                f"{type(redis_del_err).__name__}: "
                                f"{redis_del_err}"
                            )

        await cls._add_security_delay()

        if not format_valid:
            return False, "Token missing or empty"
        if not match_valid:
            return False, "Token mismatch"
        if check_redis:
            if not redis_valid:
                return False, "Token not found in store"
            if not expiry_valid:
                return False, "Token expired"

        return True, ""

    @classmethod
    async def revoke_token(cls, token: str) -> bool:
        db = _get_db()
        logger = _get_module_logger(__name__)

        token_key = f"csrf_token:{token}"
        token_data = await db.get(token_key)

        if token_data:
            await db.delete(token_key)
            logger.debug(f"CSRF token revoked: {token[:8]}...")
            return True

        return False

    @classmethod
    async def is_token_valid_for_https_transition(
        cls, token: str, client_ip: str
    ) -> bool:
        db = _get_db()

        if not token:
            return False

        token_key = f"csrf_token:{token}"
        token_data = await db.get(token_key)

        if not token_data or not isinstance(token_data, dict):
            return False

        stored_ip = token_data.get("client_ip", "")
        if stored_ip != client_ip:
            return False

        created_at = token_data.get("created_at", 0)
        if time.time() - created_at > cls.TOKEN_LIFETIME:
            return False

        portal_type = token_data.get("portal_type", "")
        if portal_type != "http":
            return False

        return True

    @classmethod
    async def _check_rate_limit(cls, client_ip: str) -> bool:
        db = _get_db()
        logger = _get_module_logger(__name__)

        rate_key = f"csrf_rate_limit:{client_ip}"
        current_count = await db.get(rate_key) or 0

        if current_count >= cls.RATE_LIMIT_MAX:
            logger.warning(f"CSRF token rate limit exceeded for {client_ip}")
            await cls._log_rate_limit_violation(client_ip)
            return False

        await db.set(rate_key, current_count + 1, expire=cls.RATE_LIMIT_WINDOW)
        return True

    @classmethod
    async def _log_rate_limit_violation(cls, client_ip: str):
        logger = _get_module_logger(__name__)
        try:
            from datetime import UTC, datetime

            from ....infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="csrf_rate_limit_exceeded",
                ip_address=client_ip,
                details={
                    "event_type": "csrf_rate_limit_violation",
                    "timestamp": datetime.now(UTC).isoformat(),
                },
                severity="medium",
            )
        except Exception as e:
            logger.error(f"Failed to log CSRF rate limit violation: {e}")

    @classmethod
    def _normalize_token(cls, token: str) -> str:
        if not token:
            return "0" * cls.TOKEN_LENGTH

        if len(token) < cls.TOKEN_LENGTH:
            return token + "0" * (cls.TOKEN_LENGTH - len(token))
        if len(token) > cls.TOKEN_LENGTH:
            return token[: cls.TOKEN_LENGTH]

        return token

    @classmethod
    def _hash_user_agent(cls, user_agent: str) -> str:
        if not user_agent:
            return "unknown"
        return hashlib.sha256(user_agent.encode()).hexdigest()[:16]

    @classmethod
    async def _add_security_delay(cls):
        import asyncio

        delay = secrets.randbelow(5) / 1000 + 0.001
        await asyncio.sleep(delay)
