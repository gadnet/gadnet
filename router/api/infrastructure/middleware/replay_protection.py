#!/usr/bin/env python3

from datetime import UTC, datetime
from typing import Annotated

from fastapi import Header, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from ..http.client_ip import get_client_ip
from ..logging.logger_factory import get_module_logger
from .csrf.exempt import matches_path_prefix

_FUTURE_TOLERANCE_SECONDS = 60


async def require_verified_replay_headers(
    request: Request,
    timestamp: Annotated[
        str, Header(alias="X-Request-Timestamp", min_length=1, max_length=64)
    ],
    nonce: Annotated[
        str, Header(alias="X-Request-Nonce", pattern=r"^[0-9a-fA-F]{16,128}$")
    ],
) -> None:
    if getattr(request.state, "verified_replay_headers", None) != (timestamp, nonce):
        raise HTTPException(503, "Request integrity verification unavailable")


def _get_db():
    from api.core.database import db

    return db


class ReplayProtectionMiddleware(BaseHTTPMiddleware):

    def __init__(self, app, max_age_seconds: int = 300):
        super().__init__(app)
        self.max_age_seconds = max_age_seconds
        self.nonce_expiry_seconds = max(
            max_age_seconds * 2, max_age_seconds + _FUTURE_TOLERANCE_SECONDS
        )

        self.exempt_paths: set[str] = {
            "/health",
            "/docs",
            "/openapi.json",
            "/favicon",
            "/favicon.ico",
            "/csrf-token",
            "/auth/login",
            "/api/webauthn/register/begin",
            "/auth/webauthn/authenticate/begin",
            "/registration/admin/validate-pin",
            "/registration/admin/webauthn/begin",
            "/registration/admin/webauthn/complete",
        }
        self.exempt_prefixes = ("/static/",)

        self.exempt_methods: set[str] = {"GET", "HEAD", "OPTIONS"}

        get_module_logger(__name__).info(
            f"Replay protection middleware initialized (max_age: {max_age_seconds}s)"
        )

    async def dispatch(self, request: Request, call_next):
        if (
            self._is_exempt_path(request.url.path)
            or request.method in self.exempt_methods
        ):
            return await call_next(request)

        try:
            timestamp_valid, timestamp_error = await self._validate_timestamp(request)
            if not timestamp_valid:
                get_module_logger(__name__).warning(
                    f"Replay protection: Invalid timestamp from {get_client_ip(request)}: {timestamp_error}"
                )
                return JSONResponse({"detail": timestamp_error}, status_code=403)

            nonce_valid, nonce_error = await self._validate_nonce(request)
            if not nonce_valid:
                get_module_logger(__name__).warning(
                    f"Replay protection: Invalid nonce from {get_client_ip(request)}: {nonce_error}"
                )
                return JSONResponse({"detail": nonce_error}, status_code=403)

            timestamp = request.headers.get("X-Request-Timestamp")
            nonce = request.headers.get("X-Request-Nonce")
            if timestamp and nonce:
                request.state.verified_replay_headers = timestamp, nonce

        except Exception as e:
            get_module_logger(__name__).error(
                "Replay protection middleware error (%s)", type(e).__name__
            )
            return JSONResponse(
                {"detail": "Request validation error - request rejected for security"},
                status_code=500,
            )
        return await call_next(request)

    def _is_exempt_path(self, path: str) -> bool:
        return path.removesuffix("/") in self.exempt_paths or matches_path_prefix(
            path, self.exempt_prefixes
        )

    async def _validate_timestamp(self, request: Request) -> tuple[bool, str | None]:
        try:
            timestamp_header = request.headers.get("X-Request-Timestamp")
            if not timestamp_header:
                get_module_logger(__name__).debug(
                    f"Request from {get_client_ip(request)} has no timestamp header"
                )
                return True, None
            if len(timestamp_header) > 64 or not timestamp_header.isascii():
                return False, "Invalid timestamp format"

            try:
                if timestamp_header.isdigit():
                    request_time = datetime.fromtimestamp(int(timestamp_header), UTC)
                else:
                    request_time = datetime.fromisoformat(
                        timestamp_header.replace("Z", "+00:00")
                    )
            except (ValueError, OSError, OverflowError):
                return False, "Invalid timestamp format"
            if request_time.tzinfo is None:
                return False, "Invalid timestamp format"

            current_time = datetime.now(UTC)
            age_seconds = (current_time - request_time).total_seconds()

            if age_seconds > self.max_age_seconds:
                return (
                    False,
                    f"Request too old: {age_seconds:.0f}s (max: {self.max_age_seconds}s)",
                )

            if age_seconds < -_FUTURE_TOLERANCE_SECONDS:
                return (
                    False,
                    f"Request timestamp is in the future: {-age_seconds:.0f}s ahead",
                )

            get_module_logger(__name__).debug(
                f"Timestamp validated for {get_client_ip(request)}: {age_seconds:.1f}s old"
            )
            return True, None

        except Exception as e:
            get_module_logger(__name__).error(
                "Error validating timestamp (%s)", type(e).__name__
            )
            return False, "Timestamp validation error"

    async def _validate_nonce(self, request: Request) -> tuple[bool, str | None]:
        try:
            nonce = request.headers.get("X-Request-Nonce")
            if not nonce:
                get_module_logger(__name__).debug(
                    f"Request from {get_client_ip(request)} has no nonce header"
                )
                return True, None

            if len(nonce) < 16:
                return False, "Nonce too short (min 16 characters)"

            if len(nonce) > 128:
                return False, "Nonce too long (max 128 characters)"

            if not all(c in "0123456789abcdefABCDEF" for c in nonce):
                return False, "Nonce must be hexadecimal"

            nonce_key = f"request_nonce:{nonce}"
            prefetch = getattr(request.state, "integrity_prefetch", None) or {}
            client_ip = get_client_ip(request)
            if not prefetch.get(nonce_key) and await _get_db().set_nx(
                nonce_key,
                {
                    "used_at": datetime.now(UTC).isoformat(),
                    "client_ip": client_ip,
                },
                expire=self.nonce_expiry_seconds,
            ):
                return True, None

            get_module_logger(__name__).warning(
                "REPLAY ATTACK DETECTED: Duplicate nonce from %s", client_ip
            )

            from ..logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="replay_attack_blocked",
                ip_address=client_ip,
                details={"method": request.method},
                severity="high",
            )

            return False, "Nonce already used - replay attack blocked"

        except Exception as e:
            get_module_logger(__name__).error(
                "Error validating nonce (%s)", type(e).__name__
            )
            return False, "Nonce validation error"
