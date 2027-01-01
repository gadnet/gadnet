import json
from http.cookies import SimpleCookie
from typing import Any

from fastapi import APIRouter, Body, HTTPException, Request, Response

from api.browser.schemas import (
    PairApprovedResponse,
    PairCancelledResponse,
    PairConfirmationResponse,
    RemoteVaultKeyResponse,
)

from . import routes, store
from .remote_config import get_settings
from .remote_routes import identity

remote_profile_router = APIRouter(
    prefix="/browser/remote/profile", tags=["Browser Remote Access"]
)


async def _session(request):
    if not (await get_settings()).requested_enabled:
        raise HTTPException(403, "disabled")
    return await identity(request)


def _ceremony_key(binding):
    from ..auth.webauthn.utils import hash_ceremony_binding

    return "browser:native_ceremony:" + hash_ceremony_binding(binding or "")


async def _approval(request, payload, session):
    from ..auth.webauthn.utils import read_ceremony_cookie

    try:
        digest, record = await store._approval_record(
            routes._approval_id(payload), read_ceremony_cookie(request)
        )
    except store.PairingRefused as exc:
        raise HTTPException(400, "approval_invalid") from exc
    if (
        record.get("remote_profile_session") != session["session_id"]
        or record.get("username") != session["username"]
        or record.get("user_uuid") != session["user_uuid"]
    ):
        raise HTTPException(403, "wrong_app_key")
    return digest, record


@remote_profile_router.post(
    "/native/challenge",
    responses={
        200: {
            "model": dict[str, Any],
            "description": "WebAuthn authentication options.",
        }
    },
)
async def challenge(request: Request, response: Response, payload: dict = Body(...)):
    from ..auth.webauthn.utils import read_ceremony_cookie
    from ..core.config import get_config

    session = await _session(request)
    if payload.get("username") != session["username"]:
        raise HTTPException(403, "other_person")
    result = await routes.pair_challenge(request, response, payload)
    if isinstance(result, dict) and result.get("nativePasskeys") == 1:
        cookie = SimpleCookie()
        cookie.load(response.headers.get("set-cookie", ""))
        binding = cookie.get("gadnet_webauthn_ceremony")
        key = _ceremony_key(binding.value if binding else read_ceremony_cookie(request))
        record = await store.db.get(key)
        if not record:
            raise HTTPException(401, "passkey_failed")
        await store.db.set(
            key,
            record | {"remote_profile_session": session["session_id"]},
            expire=get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT,
        )
    return result


@remote_profile_router.post(
    "/native/complete",
    responses={200: {"model": PairConfirmationResponse}},
)
async def complete(request: Request, payload: dict = Body(...)):
    from ..auth.webauthn.utils import read_ceremony_cookie

    session = await _session(request)
    native = await store.db.get(_ceremony_key(read_ceremony_cookie(request)))
    if not native or native.get("remote_profile_session") != session["session_id"]:
        raise HTTPException(403, "wrong_app_key")
    if store.redirect_purpose(str(payload.get("redirect_uri") or "")) != "unlock":
        raise HTTPException(400, "invalid_remote_profile_request")
    result = await routes.pair_complete(request, payload)
    if result.status_code == 200:
        body = json.loads(result.body)
        cookie = SimpleCookie()
        cookie.load(result.headers.get("set-cookie", ""))
        binding = cookie["gadnet_webauthn_ceremony"].value
        digest, pending = await store._approval_record(
            body["confirm"]["approval"], binding
        )
        if (
            pending["username"] != session["username"]
            or pending["user_uuid"] != session["user_uuid"]
        ):
            await store.discard_pair_approval(body["confirm"]["approval"], binding)
            raise HTTPException(403, "other_person")
        await store.db.set(
            store._APPROVAL_PREFIX + digest,
            pending | {"remote_profile_session": session["session_id"]},
            expire=body["expires_in"],
        )
    return result


@remote_profile_router.post(
    "/approve",
    responses={200: {"model": PairApprovedResponse}},
)
async def approve(request: Request, payload: dict = Body(...)):
    session = await _session(request)
    await _approval(request, payload, session)
    return await routes.pair_approve(request, payload)


@remote_profile_router.post(
    "/cancel",
    responses={200: {"model": PairCancelledResponse}},
)
async def cancel(request: Request, payload: dict = Body(...)):
    session = await _session(request)
    await _approval(request, payload, session)
    return await routes.pair_cancel(request, payload)


@remote_profile_router.post(
    "/unlock",
    responses={200: {"model": RemoteVaultKeyResponse}},
)
async def unlock(request: Request, payload: dict = Body(...)):
    session = await _session(request)
    code = payload.get("code")
    if (
        not isinstance(code, str)
        or not code
        or len(code) > 256
        or payload.get("enrol_code")
    ):
        raise HTTPException(400, "invalid_remote_profile_request")
    key = store._PAIR_PREFIX + store._sha256_hex(code)
    record = await store.db.get(key)
    if not record or record.get("remote_profile_session") != session["session_id"]:
        raise HTTPException(403, "wrong_app_key")
    try:
        vault_key = await store.unlock_vault(
            session=session, code=code, code_verifier=payload.get("code_verifier")
        )
    except store.PairingRefused as exc:
        raise HTTPException(403, str(exc)) from exc
    return {"vault_key": vault_key}
