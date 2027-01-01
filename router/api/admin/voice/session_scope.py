import json
from uuid import NAMESPACE_OID, UUID, uuid5

from fastapi import HTTPException, Request

from ...auth.models import User
from ...core.config import ENVIRONMENT


def _jwt_scope(claims: object, user: User) -> tuple[str, str, str] | None:
    if not isinstance(claims, dict) or claims.get("type") != "access":
        return None
    username = claims.get("username")
    subject = claims.get("sub")
    belongs_to_user = (
        username == user.username if username else subject in (user.username, user.uuid)
    )
    if not belongs_to_user:
        return None
    session_id = claims.get("sid") or claims.get("jti")
    generation = claims.get("auth_proof_id") or claims.get("jti")
    if not (
        isinstance(session_id, str)
        and 0 < len(session_id) <= 128
        and isinstance(generation, str)
        and 0 < len(generation) <= 128
    ):
        return None
    return "jwt", session_id, generation


async def scoped_conversation_id(
    request: Request, user: User, identifier: UUID
) -> UUID:
    from ...auth.endpoints import _extract_token_from_request
    from ...security.manager import security_manager

    for claims in (
        getattr(request.state, "verified_passkey_claims", None),
        getattr(request.state, "user", None),
    ):
        if scope := _jwt_scope(claims, user):
            break
    else:
        token = _extract_token_from_request(request)
        claims = (
            await security_manager.validate_jwt_token(token, "access")
            if token
            else None
        )
        scope = _jwt_scope(claims, user)

    if scope is None and getattr(request.state, "cert_verified", False):
        binding = getattr(request.state, "cert_binding", None)
        serial = getattr(request.state, "cert_serial", None)
        if (
            isinstance(serial, str)
            and serial
            and getattr(binding, "username", None) == user.username
        ):
            verified_at = getattr(binding, "two_fa_verified_at", None)
            generation = verified_at.isoformat() if verified_at is not None else ""
            scope = "certificate", serial, generation
    if scope is None:
        if ENVIRONMENT in {"development", "testing"}:
            return identifier
        raise HTTPException(401, {"message": "Sign in again to use the assistant."})

    parts = ("gadnet-voice", user.username, *scope, str(identifier))
    return uuid5(NAMESPACE_OID, json.dumps(parts, ensure_ascii=True))
