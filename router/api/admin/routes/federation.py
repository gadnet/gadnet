from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from api.i18n import _

from ...auth.dependencies import (
    rate_limit_dependency,
    require_admin,
    verify_csrf_token_state_changing,
)
from ...auth.fresh_proof import has_fresh_proof
from ...auth.models import User
from ...core.exceptions import HTTPBadRequestError, HTTPServiceUnavailableError
from ...federation import gateway, relays, serve, service, terms
from ...federation import protocol as P
from ...federation.crypto import FederationCryptoUnavailable, pq_available
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)
_STEP_UP_WINDOW_SECONDS = 300
_MAX_DOCUMENT_CHARS = 65536

federation_router = APIRouter(
    prefix="/federation",
    tags=["Router federation"],
    dependencies=[Depends(require_admin)],
)


def _messages() -> dict[str, str]:
    return {
        "fingerprint_format": _("A fingerprint has 64 hexadecimal characters."),
        "fingerprint_mismatch": _(
            "The fingerprint you typed does not match this fleet. Do not trust it."
        ),
        "anchor_invalid": _("This is not a valid, self-signed fleet key."),
        "anchor_exists": _("This fleet is already trusted."),
        "anchor_limit": _("Too many trusted fleets. Remove one first."),
        "anchor_builtin": _("The built-in GADNET fleet cannot be removed."),
        "anchor_not_found": _("Trust the fleet's key first."),
        "revocations_invalid": _(
            "This revocation list is not signed by a trusted fleet."
        ),
        "revocations_older": _(
            "This revocation list is not newer than the one already loaded."
        ),
        "passport_invalid": _("This passport is not signed by a trusted fleet."),
        "passport_not_ours": _("This passport was issued for another router."),
        "passport_expired": _("This passport has expired."),
        "passport_missing": _("This router holds no passport from that fleet."),
        "passport_limit": _("Too many passports. Remove one first."),
        "clock_untrusted": _(
            "The router clock is not synchronised yet. Try again when it is."
        ),
        "too_many_challenges": _("Too many open challenges. Wait a few minutes."),
        "challenge_invalid": _("This is not a valid challenge."),
        "challenge_own": _("This challenge was created by this router."),
        "challenge_expired": _("This challenge has expired. Ask for a new one."),
        "challenge_unknown": _(
            "This answer is for a challenge this router did not create, or was already used."
        ),
        "presentation_invalid": _("This is not a valid answer."),
        "router_not_verified": _("Verify the router first, then trust it."),
        "offer_too_large": _(
            "The offer is too large to send. Offer this partner fewer services."
        ),
        "router_limit": _("Too many trusted routers. Remove one first."),
        "router_not_found": _("This router is not trusted."),
        "trusted_file_invalid": _(
            "The list of trusted routers failed its signature check, so no partner "
            "is admitted. Verify and trust your partners again to start a new list."
        ),
        "service_target": _("Enter the device's IP address, for example from Devices."),
        "service_target_zone": _(
            "This address is in no zone, or in the admin or isolation zone. "
            "Those are never opened to another router."
        ),
        "service_invalid": _(
            "Check the service: a name, a protocol and a port from 1 to 65535. "
            "A public name looks like service.example."
        ),
        "services_limit": _("Too many services for one router. Remove one first."),
        "zone_unknown": _("One of the chosen zones does not exist."),
        "service_turn_name": _(
            "A call relay (TURN) needs a public name. The call service puts it "
            "in its TURN address, and the other router's devices resolve it."
        ),
        "service_upstream_local_name": _(
            "HTTPS host translation requires a local public name ending in .lan, "
            ".internal, .home.arpa or .gadnet so the partner router's CA can issue "
            "a trusted certificate."
        ),
        "relay_invalid": _(
            "Enter the relay as wss://host[:port][/path] and, if it has its own "
            "certificate, its SHA-256 fingerprint."
        ),
        "offer_invalid": _("This is not a valid service offer."),
        "offer_not_ours": _("This offer was made for another router."),
        "offer_unknown_router": _(
            "This offer comes from a router you do not trust. Verify and trust it first."
        ),
        "offer_older": _(
            "This offer is not newer than the one already loaded from that router."
        ),
        "router_fingerprint_mismatch": _(
            "The fingerprint ending you typed does not match this router. "
            "Do not trust it."
        ),
        "verifier_fingerprint_mismatch": _(
            "The fingerprint ending you typed does not match the router that "
            "made this challenge. Do not answer it."
        ),
        "offer_relay_invalid": _(
            "The offer names a relay that is not wss:// or points inside this "
            "network. Ask the other router's admin to check its relay."
        ),
        "names_invalid": _("Choose the names from the offer."),
        "name_not_offered": _("This name is not in the offer loaded from that router."),
        "name_reserved": _("This name belongs to this router and cannot be used."),
        "name_protected": _(
            "This name belongs to a service this router relies on (secure DNS, "
            "updates, time or the relay). Another router cannot answer for it."
        ),
        "rotation_reason": _("Choose why the key is replaced."),
        "rotation_mode": _("Choose a fixed key or automatic rotation."),
        "rotation_not_agreed": _(
            "Automatic rotation changes the key your partners know. Confirm that "
            "you agreed it with the admins of your partner routers."
        ),
        "rotation_days_invalid": _("Rotate every 7 to 730 days."),
        "signer_unavailable": _(
            "The router key signer did not answer. Try again in a minute."
        ),
        "succession_no_path": _("The new key does not follow from a trusted one."),
    }


def _fail(exc: service.FederationError) -> HTTPBadRequestError:
    return HTTPBadRequestError(detail=_messages().get(exc.code, _("Request refused.")))


async def _fresh(request: Request, user: User) -> None:
    if await has_fresh_proof(request, user.username, _STEP_UP_WINDOW_SECONDS):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
            "message": _(
                "Confirm it is you (passkey sign-in within the last 5 minutes, "
                "or the admin certificate) before changing router trust."
            ),
            "step_up_required": True,
            "return_to": "/admin/federation",
            "username": user.username,
        },
    )


def _require_pq() -> None:
    if not pq_available():
        raise HTTPServiceUnavailableError(
            detail=_(
                "Post-quantum signatures (ML-DSA) are not available on this system, "
                "so router trust is disabled."
            )
        )


async def _run(func: Any, *args: Any) -> Any:
    _require_pq()
    try:
        return await run_in_threadpool(func, *args)
    except service.FederationError as exc:
        raise _fail(exc) from exc
    except FederationCryptoUnavailable as exc:
        raise HTTPServiceUnavailableError(detail=str(exc)) from exc


async def _audit(event: str, user: User, **details: Any) -> None:
    try:
        await audit_logger.log_event(
            f"federation_{event}", username=user.username, details=details
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("Federation audit write failed (%s)", type(exc).__name__)


class DocumentBody(BaseModel):
    document: str = Field(min_length=2, max_length=_MAX_DOCUMENT_CHARS)


class AnchorBody(DocumentBody):
    fingerprint: str = Field(min_length=64, max_length=128)


class FingerprintBody(BaseModel):
    fingerprint: str = Field(min_length=64, max_length=128)


class SuspendBody(FingerprintBody):
    reason: str = Field(default="", max_length=120)


class OfferBody(FingerprintBody):
    rotate_secret: bool = False


class TrustBody(FingerprintBody):
    label: str = Field(default="", max_length=64, pattern=r"^[^\x00-\x1f\x7f]*$")
    confirm: str = Field(min_length=32, max_length=128)


class AnswerBody(DocumentBody):
    confirm: str = Field(min_length=32, max_length=128)


class NamesBody(FingerprintBody):
    names: list[str] = Field(default_factory=list, max_length=P.MAX_OFFERED_SERVICES)


class ServiceBody(BaseModel):
    id: str | None = Field(default=None, max_length=8)
    name: str = Field(min_length=1, max_length=64)
    protocol: str = Field(min_length=2, max_length=5)
    port: int = Field(ge=1, le=65535)
    target_host: str = Field(min_length=2, max_length=45)
    public_name: str | None = Field(default=None, max_length=253)
    entry_path: str | None = Field(default=None, max_length=256)
    upstream_host: str | None = Field(default=None, max_length=253)
    upstream_cert_sha256: str | None = Field(default=None, max_length=128)
    peer_hosts: list[str] = Field(default_factory=list, max_length=8)


class RelayBody(BaseModel):
    mode: str = Field(default="router", max_length=8)
    url: str | None = Field(default=None, max_length=256)
    certificate_sha256: str | None = Field(default=None, max_length=128)


class TermsBody(FingerprintBody):
    services: list[ServiceBody] = Field(
        default_factory=list, max_length=P.MAX_OFFERED_SERVICES
    )
    allowed_zones: list[str] = Field(default_factory=list, max_length=32)
    relay: RelayBody = Field(default_factory=RelayBody)


_MUTATION = [Depends(verify_csrf_token_state_changing), Depends(rate_limit_dependency)]


@federation_router.get(
    "", responses=ADMIN_RESPONSES, summary="This router's federation identity and trust"
)
async def federation_status(_user: User = Depends(require_admin)) -> dict[str, Any]:
    from ...browser import remote_connector

    household = remote_connector.STATE

    data: dict[str, Any] = await run_in_threadpool(service.summary)
    data["transport"] = {
        "gateway": {
            "enabled": gateway.STATE.get("enabled", False),
            "error": gateway.STATE.get("error"),
            "routes": gateway.STATE.get("routes", []),
            "skipped": gateway.STATE.get("skipped", []),
            "errors": gateway.STATE.get("errors", {}),
        },
        "router_relay": {
            "stage": household.get("stage"),
            "connected": household.get("connected", False),
            "last_error": household.get("last_error"),
        },
        "partner_relays": {
            url: {
                k: v for k, v in st.items() if k in ("stage", "connected", "last_error")
            }
            for url, st in relays.STATE.items()
        },
        "streams": serve.status(),
    }
    fingerprint = (data.get("router") or {}).get("fingerprint") or ""
    partners = data.get("trusted_routers") or []
    data["name_prefix"] = (
        terms.own_prefix(partners[0], fingerprint)
        if partners
        else fingerprint[: P.NAME_PREFIX_CHARS]
    ) or None
    data["calls"] = await _call_relay_settings(
        data.get("trusted_routers") or [], fingerprint
    )
    return data


async def _call_relay_settings(
    routers: list[dict[str, Any]], fingerprint: str
) -> dict[str, Any] | None:
    from ...browser import turn

    names = sorted(
        {
            f"turn:{P.partner_name(terms.own_prefix(r, fingerprint), svc['public_name'])}"
            f":{svc['port']}"
            "?transport=tcp"
            for r in routers
            for svc in r.get("offered") or []
            if svc.get("protocol") == "turn" and svc.get("public_name")
        }
    )
    if not names:
        return None
    try:
        credentials = await turn.federation_credentials()
    except Exception:  # noqa: BLE001
        credentials = {"username": turn.FEDERATION_USERNAME, "credential": ""}
    return {"enabled": turn.turn_enabled(), "urls": names, **credentials}


@federation_router.post(
    "/membership-request",
    responses=ADMIN_RESPONSES,
    summary="Create the request a fleet owner signs into a passport",
    dependencies=_MUTATION,
)
async def membership_request(user: User = Depends(require_admin)) -> dict[str, Any]:
    result: dict[str, Any] = await _run(service.membership_request)
    await _audit("membership_request", user)
    return result


@federation_router.post(
    "/fleets",
    responses=ADMIN_RESPONSES,
    summary="Trust a fleet after comparing its fingerprint",
    dependencies=_MUTATION,
)
async def add_fleet(
    body: AnchorBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    item = await _run(service.add_anchor, body.document, body.fingerprint)
    await _audit(
        "fleet_trusted",
        user,
        fleet_id=item.anchor.fleet_id,
        fingerprint=item.anchor.fingerprint,
    )
    return {"fleet_id": item.anchor.fleet_id, "fingerprint": item.anchor.fingerprint}


@federation_router.post(
    "/fleets/remove",
    responses=ADMIN_RESPONSES,
    summary="Stop trusting a fleet",
    dependencies=_MUTATION,
)
async def remove_fleet(
    body: FingerprintBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, bool]:
    await _fresh(request, user)
    await _run(service.remove_anchor, body.fingerprint)
    await _audit("fleet_removed", user, fingerprint=body.fingerprint)
    return {"success": True}


@federation_router.post(
    "/revocations",
    responses=ADMIN_RESPONSES,
    summary="Load a fleet's signed revocation list",
    dependencies=_MUTATION,
)
async def load_revocations(
    body: DocumentBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    crl = await _run(service.import_revocations, body.document)
    serve.kick_recheck()
    relays.notify_secrets_changed()
    gateway.kick()
    await _audit("revocations_loaded", user, fleet_id=crl.fleet_id, number=crl.number)
    return {"fleet_id": crl.fleet_id, "number": crl.number, "revoked": len(crl.revoked)}


@federation_router.post(
    "/passports",
    responses=ADMIN_RESPONSES,
    summary="Store a passport issued to this router (member or guest)",
    dependencies=_MUTATION,
)
async def import_passport(
    body: DocumentBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    doc = await _run(service.import_passport, body.document)
    await _audit(
        "passport_stored", user, fleet_id=doc.fleet_id, role=doc.role, serial=doc.serial
    )
    return {"fleet_id": doc.fleet_id, "role": doc.role, "not_after": doc.not_after}


@federation_router.post(
    "/passports/remove",
    responses=ADMIN_RESPONSES,
    summary="Drop this router's passport from one fleet",
    dependencies=_MUTATION,
)
async def remove_passport(
    body: FingerprintBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, bool]:
    await _fresh(request, user)
    await _run(service.remove_passport, body.fingerprint)
    await _audit("passport_removed", user, fleet_fingerprint=body.fingerprint)
    return {"success": True}


@federation_router.post(
    "/challenges",
    responses=ADMIN_RESPONSES,
    summary="Create a one-time challenge for another router to answer",
    dependencies=_MUTATION,
)
async def create_challenge(user: User = Depends(require_admin)) -> dict[str, Any]:
    challenge = await _run(service.create_challenge)
    await _audit("challenge_created", user)
    return dict(challenge.model_dump(mode="json"))


@federation_router.post(
    "/answer/preview",
    responses=ADMIN_RESPONSES,
    summary="Show who made a challenge before answering it",
    dependencies=_MUTATION,
)
async def preview_challenge(
    body: DocumentBody, _user: User = Depends(require_admin)
) -> dict[str, Any]:
    result: dict[str, Any] = await _run(service.challenge_preview, body.document)
    return result


@federation_router.post(
    "/answer",
    responses=ADMIN_RESPONSES,
    summary="Answer another router's challenge with this router's key",
    dependencies=_MUTATION,
)
async def answer_challenge(
    body: AnswerBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    result: dict[str, Any] = await _run(service.present, body.document, body.confirm)
    await _audit(
        "challenge_answered",
        user,
        verifier=result.get("verifier"),
        fleets=[p.get("fleet_id") for p in result.get("passports", [])],
    )
    return result


@federation_router.post(
    "/verify",
    responses=ADMIN_RESPONSES,
    summary="Verify another router's answer to this router's challenge",
    dependencies=_MUTATION,
)
async def verify_router(
    body: DocumentBody, user: User = Depends(require_admin)
) -> dict:
    verdict = await _run(service.verify, body.document)
    await _audit(
        "router_verified",
        user,
        router_fingerprint=verdict.router_fingerprint,
        identity_verified=verdict.identity_verified,
        membership=verdict.membership,
    )
    return dict(verdict.model_dump(mode="json"))


@federation_router.post(
    "/routers",
    responses=ADMIN_RESPONSES,
    summary="Trust a router verified in the last 15 minutes",
    dependencies=_MUTATION,
)
async def trust_router(
    body: TrustBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    entry: dict[str, Any] = await _run(
        service.trust_router,
        body.fingerprint,
        body.label,
        user.username,
        body.confirm,
    )
    gateway.kick()
    await _audit(
        "router_trusted",
        user,
        router_fingerprint=entry["fingerprint"],
        membership=entry["membership"],
    )
    return entry


class RotationPolicyBody(BaseModel):
    mode: str = Field(pattern="^(fixed|automatic)$")
    days: int = Field(default=90, ge=0, le=730)
    agreed: bool = False


@federation_router.post(
    "/key/policy",
    responses=ADMIN_RESPONSES,
    summary="Choose a fixed federation key or automatic rotation",
    dependencies=_MUTATION,
)
async def set_rotation_policy(
    body: RotationPolicyBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    status_ = await _run(service.set_rotation_policy, body.mode, body.days, body.agreed)
    await _audit(
        "key_rotation_policy",
        user,
        mode=body.mode,
        days=status_.get("rotation_days"),
        agreed_with_partners=body.agreed,
    )
    return status_


class RotateBody(BaseModel):
    reason: str = Field(pattern="^(routine|compromised)$")


@federation_router.post(
    "/key/rotate",
    responses=ADMIN_RESPONSES,
    summary="Replace this router's federation key",
    dependencies=_MUTATION,
)
async def rotate_key(
    body: RotateBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    status_ = await _run(service.rotate_key, body.reason)
    await service.persist_key_change()
    gateway.kick()
    await _audit(
        "key_rotated",
        user,
        reason=body.reason,
        router_fingerprint=status_.get("fingerprint"),
    )
    return status_


@federation_router.post(
    "/routers/suspend",
    responses=ADMIN_RESPONSES,
    summary="Suspend a trusted router without losing its terms",
    dependencies=_MUTATION,
)
async def suspend_router(
    body: SuspendBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, bool]:
    await _fresh(request, user)
    await _run(service.suspend_router, body.fingerprint, user.username, body.reason)
    serve.kick_recheck()
    relays.notify_secrets_changed()
    gateway.kick()
    await _audit(
        "router_suspended",
        user,
        router_fingerprint=body.fingerprint,
        reason=body.reason.strip()[:120],
    )
    return {"success": True}


@federation_router.post(
    "/routers/resume",
    responses=ADMIN_RESPONSES,
    summary="Resume a suspended trusted router",
    dependencies=_MUTATION,
)
async def resume_router(
    body: FingerprintBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, bool]:
    await _fresh(request, user)
    await _run(service.resume_router, body.fingerprint)
    serve.kick_recheck()
    relays.notify_secrets_changed()
    gateway.kick()
    await _audit("router_resumed", user, router_fingerprint=body.fingerprint)
    return {"success": True}


@federation_router.post(
    "/routers/remove",
    responses=ADMIN_RESPONSES,
    summary="Stop trusting a router",
    dependencies=_MUTATION,
)
async def untrust_router(
    body: FingerprintBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, bool]:
    await _fresh(request, user)
    await _run(service.untrust_router, body.fingerprint)
    await relays.delete_partner_secrets(body.fingerprint)
    serve.kick_recheck()
    relays.notify_secrets_changed()
    gateway.kick()
    await _audit("router_untrusted", user, router_fingerprint=body.fingerprint)
    return {"success": True}


@federation_router.post(
    "/routers/terms",
    responses=ADMIN_RESPONSES,
    summary="Set what this router opens to a trusted router and who may use its services",
    dependencies=_MUTATION,
)
async def set_router_terms(
    body: TermsBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    view: dict[str, Any] = await _run(
        terms.set_terms,
        body.fingerprint,
        [s.model_dump() for s in body.services],
        body.allowed_zones,
        body.relay.model_dump(),
    )
    serve.kick_recheck()
    relays.notify_secrets_changed()
    gateway.kick()
    await _audit(
        "router_terms_changed",
        user,
        router_fingerprint=view["fingerprint"],
        services=[
            {"name": s["name"], "protocol": s["protocol"], "port": s["port"]}
            for s in view["offered"]
        ],
        allowed_zones=view["allowed_zones"],
        relay=view["relay"].get("mode"),
    )
    return view


@federation_router.post(
    "/routers/offer",
    responses=ADMIN_RESPONSES,
    summary="Sign the service offer for a trusted router",
    dependencies=_MUTATION,
)
async def create_offer(
    body: OfferBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    _require_pq()
    try:
        relay = await run_in_threadpool(terms.relay_config_for, body.fingerprint)
    except service.FederationError as exc:
        raise _fail(exc) from exc
    transport = await relays.transport_for(
        relay, partner=body.fingerprint, rotate_secret=body.rotate_secret
    )
    offer: dict[str, Any] = await _run(terms.create_offer, body.fingerprint, transport)
    relays.notify_secrets_changed()
    await _audit(
        "offer_created",
        user,
        router_fingerprint=offer["recipient"],
        number=offer["number"],
        services=len(offer["services"]),
        secret_rotated=body.rotate_secret,
    )
    return offer


@federation_router.post(
    "/offers",
    responses=ADMIN_RESPONSES,
    summary="Load a service offer signed by a trusted router",
    dependencies=_MUTATION,
)
async def import_offer(
    body: DocumentBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    doc = await _run(terms.import_offer, body.document)
    sender = doc.router_key.key().fingerprint
    gateway.kick()
    names = sorted({s.public_name for s in doc.services if s.public_name})
    await _audit(
        "offer_loaded",
        user,
        router_fingerprint=sender,
        number=doc.number,
        services=len(doc.services),
        public_names=names,
        relay=doc.relay.url if doc.relay else None,
    )
    view = await run_in_threadpool(_router_view, sender)
    return {
        "router_fingerprint": sender,
        "number": doc.number,
        "services": len(doc.services),
        "pending_names": (view or {}).get("pending_names", []),
        "refused_names": (view or {}).get("refused_names", {}),
    }


def _router_view(fingerprint: str) -> dict[str, Any] | None:
    own_fp = service.own_fingerprint()
    for entry in service.trusted_routers():
        if entry.get("fingerprint") == fingerprint:
            return terms.public_view(entry, own_fingerprint=own_fp)
    return None


@federation_router.post(
    "/routers/names",
    responses=ADMIN_RESPONSES,
    summary="Approve which public names of a partner's offer this router's DNS answers",
    dependencies=_MUTATION,
)
async def approve_names(
    body: NamesBody, request: Request, user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _fresh(request, user)
    view: dict[str, Any] = await _run(terms.approve_names, body.fingerprint, body.names)
    gateway.kick()
    await _audit(
        "offer_names_approved",
        user,
        router_fingerprint=view["fingerprint"],
        names=view["approved_names"],
    )
    return view
