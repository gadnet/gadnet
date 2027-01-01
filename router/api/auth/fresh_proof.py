from __future__ import annotations

import time
from typing import TYPE_CHECKING

from ..core.database import db

if TYPE_CHECKING:
    from fastapi import Request

STEP_UP_WINDOW_SECONDS = 300


def _proof_key(payload: dict, username: str, purpose: str) -> str | None:
    sid = payload.get("sid")
    proof_id = payload.get("auth_proof_id") or payload.get("jti")
    identity = payload.get("username") or payload.get("sub")
    if identity != username or not all(
        isinstance(value, str) and 0 < len(value) <= 128 for value in (sid, proof_id)
    ):
        return None
    return f"webauthn:session-proof:{username}:{sid}:{proof_id}:{purpose}"


async def record_fresh_proof(username: str, token: str) -> None:
    from ..security.manager import security_manager

    payload = security_manager.verify_jwt_token(token)
    if not payload or payload.get("type") != "access":
        return
    for purpose in ("admin", "key-export"):
        key = _proof_key(payload, username, purpose)
        if key:
            await db.set(key, int(time.time()), expire=STEP_UP_WINDOW_SECONDS)


async def has_fresh_proof(
    request: Request,
    username: str,
    window_seconds: int = STEP_UP_WINDOW_SECONDS,
    *,
    purpose: str = "admin",
    allow_tls: bool = True,
) -> bool:
    if allow_tls and getattr(request.state, "tls_cert_verified", None) is True:
        return getattr(request.state, "cert_username", None) == username
    from ..security.manager import security_manager

    try:
        authorization = request.headers.get("authorization", "")
        token = (
            authorization[7:]
            if authorization.lower().startswith("bearer ")
            else request.cookies.get("gadnet_access_token")
        )
        if not token:
            return False
        payload = await security_manager.validate_jwt_token(token, "access")
        key = _proof_key(payload, username, purpose) if payload else None
        if not key:
            return False
        raw = await db.get(key)
        last = int(raw) if raw is not None and not isinstance(raw, bool) else 0
        age = int(time.time()) - last
        return last > 0 and 0 <= age <= min(window_seconds, STEP_UP_WINDOW_SECONDS)
    except Exception:
        return False
