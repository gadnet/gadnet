from __future__ import annotations

import hmac
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .crypto import (
    FederationSignatureError,
    HybridPublicKey,
    Signer,
    b64d,
    b64e,
)

VERSION = 1
LABEL_ANCHOR = b"gadnet-federation/fleet-anchor/v1"
LABEL_REQUEST = b"gadnet-federation/membership-request/v1"
LABEL_PASSPORT = b"gadnet-federation/passport/v1"
LABEL_REVOCATIONS = b"gadnet-federation/revocations/v1"
LABEL_PRESENTATION = b"gadnet-federation/presentation/v1"
LABEL_OFFER = b"gadnet-federation/service-offer/v1"
LABEL_TRUSTED = b"gadnet-federation/trusted-routers/v1"
NONCE_BYTES = 32
PRESENTATION_MAX_SKEW = timedelta(minutes=5)
MAX_PASSPORT_DAYS = 730
MAX_DOCUMENT_BYTES = 65536
_FLEET_ID = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,62}[a-z0-9])$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_SERIAL = re.compile(r"^[0-9a-f]{32}$")
_NAME_PATTERN = r"^[^\x00-\x1f\x7f]+$"

Membership = Literal["official", "trusted_fleet", "unknown_fleet", "none", "invalid"]
Role = Literal["member", "guest"]
MAX_PASSPORTS = 16
MAX_CHALLENGE_FLEETS = 256
MAX_OFFERED_SERVICES = 256
ServiceProtocol = Literal["http", "https", "ws", "wss", "tcp", "udp", "turn"]
_SERVICE_ID = re.compile(r"^[0-9a-f]{8}$")
_PUBLIC_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
)


NAME_PREFIX_CHARS = 12


def partner_name(router_fingerprint: str, public_name: str) -> str | None:
    name = f"{router_fingerprint[:NAME_PREFIX_CHARS]}.{public_name}"
    return name if len(name) <= 253 else None


class FederationDocumentError(ValueError):
    pass


def canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(
        {k: v for k, v in body.items() if k != "signature"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).replace(microsecond=0).isoformat()


def parse_document(raw: str | bytes | dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > MAX_DOCUMENT_BYTES:
        raise FederationDocumentError("document is larger than 64 KiB")
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, ValueError) as exc:
        raise FederationDocumentError("document is not valid JSON") from exc
    if not isinstance(value, dict):
        raise FederationDocumentError("document must be a JSON object")
    return value


class _Doc(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    v: Literal[1] = VERSION

    def body(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"signature"})


class _KeyField(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ed25519: str
    mldsa65: str

    def key(self) -> HybridPublicKey:
        return HybridPublicKey.from_json(self.model_dump())


def _check_fleet_id(value: str) -> str:
    if not _FLEET_ID.match(value):
        raise ValueError("fleet id: 3-64 lowercase letters, digits and dashes")
    return value


def _check_fingerprint(value: str) -> str:
    if not _FINGERPRINT.match(value):
        raise ValueError("fingerprint must be 64 lowercase hex characters")
    return value


def _check_time(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("timestamp must be ISO 8601") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must carry a time zone")
    return value


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


class FleetAnchor(_Doc):
    type: Literal["gadnet-federation-fleet-anchor"] = "gadnet-federation-fleet-anchor"
    fleet_id: str
    name: str = Field(min_length=1, max_length=64, pattern=_NAME_PATTERN)
    fleet_key: _KeyField
    signature: dict[str, str]

    _fid = field_validator("fleet_id")(_check_fleet_id)

    @property
    def fingerprint(self) -> str:
        return self.fleet_key.key().fingerprint

    def verify_self(self) -> None:
        self.fleet_key.key().verify(
            LABEL_ANCHOR, canonical(self.body()), self.signature
        )


class MembershipRequest(_Doc):
    type: Literal["gadnet-federation-membership-request"] = (
        "gadnet-federation-membership-request"
    )
    router_key: _KeyField
    router_name: str = Field(min_length=1, max_length=64, pattern=_NAME_PATTERN)
    created_at: str
    signature: dict[str, str]

    _t = field_validator("created_at")(_check_time)

    def verify_self(self) -> None:
        self.router_key.key().verify(
            LABEL_REQUEST, canonical(self.body()), self.signature
        )


class Passport(_Doc):
    type: Literal["gadnet-federation-passport"] = "gadnet-federation-passport"
    fleet_id: str
    fleet_fingerprint: str
    serial: str
    role: Role
    router_key: _KeyField
    router_fingerprint: str
    router_name: str = Field(min_length=1, max_length=64, pattern=_NAME_PATTERN)
    not_before: str
    not_after: str
    signature: dict[str, str]

    _fid = field_validator("fleet_id")(_check_fleet_id)
    _fp = field_validator("fleet_fingerprint", "router_fingerprint")(_check_fingerprint)
    _t = field_validator("not_before", "not_after")(_check_time)

    @field_validator("serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        if not _SERIAL.match(value):
            raise ValueError("serial must be 32 lowercase hex characters")
        return value

    def verify_with(self, fleet_key: HybridPublicKey) -> None:
        if fleet_key.fingerprint != self.fleet_fingerprint:
            raise FederationSignatureError("passport names a different fleet key")
        if self.router_key.key().fingerprint != self.router_fingerprint:
            raise FederationSignatureError(
                "passport fingerprint does not match its key"
            )
        fleet_key.verify(LABEL_PASSPORT, canonical(self.body()), self.signature)


class RevokedEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    serial: str
    revoked_at: str

    _t = field_validator("revoked_at")(_check_time)


class RevocationList(_Doc):
    type: Literal["gadnet-federation-revocations"] = "gadnet-federation-revocations"
    fleet_id: str
    fleet_fingerprint: str
    number: int = Field(ge=1)
    issued_at: str
    next_update: str
    revoked: list[RevokedEntry] = Field(default_factory=list, max_length=4096)
    signature: dict[str, str]

    _fid = field_validator("fleet_id")(_check_fleet_id)
    _fp = field_validator("fleet_fingerprint")(_check_fingerprint)
    _t = field_validator("issued_at", "next_update")(_check_time)

    def verify_with(self, fleet_key: HybridPublicKey) -> None:
        if fleet_key.fingerprint != self.fleet_fingerprint:
            raise FederationSignatureError(
                "revocation list names a different fleet key"
            )
        fleet_key.verify(LABEL_REVOCATIONS, canonical(self.body()), self.signature)

    def is_revoked(self, serial: str) -> bool:
        return any(hmac.compare_digest(e.serial, serial) for e in self.revoked)


class Challenge(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: Literal["gadnet-federation-challenge"] = "gadnet-federation-challenge"
    v: Literal[1] = VERSION
    nonce: str
    verifier: str
    fleets: list[str] = Field(default_factory=list, max_length=MAX_CHALLENGE_FLEETS)
    expires_at: str

    _fp = field_validator("verifier")(_check_fingerprint)

    @field_validator("fleets")
    @classmethod
    def _fleets(cls, value: list[str]) -> list[str]:
        return [_check_fingerprint(v) for v in value]

    _t = field_validator("expires_at")(_check_time)

    @field_validator("nonce")
    @classmethod
    def _nonce(cls, value: str) -> str:
        b64d(value, expected_len=NONCE_BYTES, field="nonce")
        return value


class Presentation(_Doc):
    type: Literal["gadnet-federation-presentation"] = "gadnet-federation-presentation"
    router_key: _KeyField
    router_name: str = Field(min_length=1, max_length=64, pattern=_NAME_PATTERN)
    passports: list[Passport] = Field(default_factory=list, max_length=MAX_PASSPORTS)
    nonce: str
    verifier: str
    issued_at: str
    signature: dict[str, str]

    _fp = field_validator("verifier")(_check_fingerprint)
    _t = field_validator("issued_at")(_check_time)


class OfferedService(BaseModel):

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str = Field(min_length=1, max_length=64, pattern=_NAME_PATTERN)
    public_name: str | None = Field(default=None, max_length=253)
    protocol: ServiceProtocol
    port: int = Field(ge=1, le=65535)

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _SERVICE_ID.match(value):
            raise ValueError("service id must be 8 lowercase hex characters")
        return value

    @field_validator("public_name")
    @classmethod
    def _public_name(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        value = value.strip().lower().rstrip(".")
        if not _PUBLIC_NAME.match(value):
            raise ValueError("public name must be a DNS name such as service.example")
        return value


class OfferRelay(BaseModel):

    model_config = ConfigDict(extra="forbid", frozen=True)

    url: str = Field(min_length=7, max_length=256)
    certificate_sha256: str | None = None
    channel: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{16,64}$")
    client_secret: str | None = Field(
        default=None, min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$"
    )

    @field_validator("certificate_sha256")
    @classmethod
    def _certificate(cls, value: str | None) -> str | None:
        return None if value in (None, "") else _check_fingerprint(str(value))


class ServiceOffer(_Doc):

    type: Literal["gadnet-federation-service-offer"] = "gadnet-federation-service-offer"
    router_key: _KeyField
    router_name: str = Field(min_length=1, max_length=64, pattern=_NAME_PATTERN)
    recipient: str
    number: int = Field(ge=1)
    issued_at: str
    services: list[OfferedService] = Field(
        default_factory=list, max_length=MAX_OFFERED_SERVICES
    )
    relay: OfferRelay | None = None
    signature: dict[str, str]

    _fp = field_validator("recipient")(_check_fingerprint)
    _t = field_validator("issued_at")(_check_time)

    def verify_self(self) -> HybridPublicKey:
        key = self.router_key.key()
        key.verify(LABEL_OFFER, canonical(self.body()), self.signature)
        return key


def load(model: type[_Doc | Challenge], raw: str | bytes | dict[str, Any]) -> Any:
    try:
        return model.model_validate(parse_document(raw))
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first.get("loc", ())) or "document"
        raise FederationDocumentError(
            f"{where}: {first.get('msg', 'invalid')}"
        ) from exc


def sign_document(model: type[_Doc], key: Signer, label: bytes, **fields: Any) -> Any:
    unsigned = {"v": VERSION, **fields, "signature": {}}
    body = model.model_validate(unsigned).body()
    return model.model_validate({**body, "signature": key.sign(label, canonical(body))})


def new_serial() -> str:
    return secrets.token_hex(16)


def new_challenge(
    verifier: str, now: datetime, ttl: timedelta, fleets: list[str]
) -> Challenge:
    return Challenge(
        nonce=b64e(secrets.token_bytes(NONCE_BYTES)),
        verifier=verifier,
        fleets=sorted(set(fleets))[:MAX_CHALLENGE_FLEETS],
        expires_at=iso(now + ttl),
    )


def present(
    key: Signer,
    router_name: str,
    passports: list[Passport],
    challenge: Challenge,
    now: datetime,
) -> Presentation:
    wanted = set(challenge.fleets)
    chosen = [
        p
        for p in passports
        if p.fleet_fingerprint in wanted
        and p.router_fingerprint == key.public.fingerprint
    ][:MAX_PASSPORTS]
    result: Presentation = sign_document(
        Presentation,
        key,
        LABEL_PRESENTATION,
        router_key=key.public.to_json(),
        router_name=router_name,
        passports=[p.model_dump(mode="json") for p in chosen],
        nonce=challenge.nonce,
        verifier=challenge.verifier,
        issued_at=iso(now),
    )
    return result


class TrustedAnchor(BaseModel):

    model_config = ConfigDict(frozen=True)

    anchor: FleetAnchor
    official: bool = False


Revocation = Literal["current", "missing", "stale", "revoked", "not_checked"]


class MembershipResult(BaseModel):

    fleet_id: str
    fleet_fingerprint: str
    fleet_name: str | None = None
    role: Role
    official: bool = False
    router_name: str | None = None
    status: Literal["valid", "unknown_fleet", "invalid"]
    serial: str
    not_after: str
    revocation: Revocation = "not_checked"
    problems: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class Verdict(BaseModel):
    identity_verified: bool
    router_fingerprint: str | None = None
    router_name: str | None = None
    attested_name: str | None = None
    membership: Membership = "none"
    memberships: list[MembershipResult] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    detail: str | None = None


def _judge_passport(
    passport: Passport,
    router_fingerprint: str,
    anchors: dict[str, TrustedAnchor],
    revocations: dict[str, RevocationList],
    now: datetime,
) -> MembershipResult:
    result = MembershipResult(
        fleet_id=passport.fleet_id,
        fleet_fingerprint=passport.fleet_fingerprint,
        role=passport.role,
        status="invalid",
        serial=passport.serial,
        not_after=passport.not_after,
    )
    trusted = anchors.get(passport.fleet_fingerprint)
    if trusted is None:
        result.status = "unknown_fleet"
        result.warnings.append("unknown_fleet")
        return result
    result.fleet_name = trusted.anchor.name
    result.official = trusted.official
    try:
        passport.verify_with(trusted.anchor.fleet_key.key())
    except FederationSignatureError:
        result.problems.append("passport_signature_invalid")
        return result
    if passport.router_fingerprint != router_fingerprint:
        result.problems.append("passport_key_mismatch")
        return result
    not_before, not_after = _time(passport.not_before), _time(passport.not_after)
    if not_after < not_before or not_after - not_before > timedelta(
        days=MAX_PASSPORT_DAYS
    ):
        result.problems.append("passport_validity_invalid")
        return result
    if not not_before <= now <= not_after:
        result.problems.append("passport_expired")
        return result
    crl = revocations.get(passport.fleet_fingerprint)
    if crl is None:
        result.revocation = "missing"
        result.warnings.append("revocation_missing")
    elif now > _time(crl.next_update):
        result.revocation = "stale"
        result.problems.append("revocation_stale")
        return result
    elif crl.is_revoked(passport.serial):
        result.revocation = "revoked"
        result.problems.append("passport_revoked")
        return result
    else:
        result.revocation = "current"
    result.status = "valid"
    result.router_name = passport.router_name
    return result


def verify_presentation(
    raw: str | bytes | dict[str, Any],
    *,
    challenge: Challenge,
    anchors: dict[str, TrustedAnchor],
    revocations: dict[str, RevocationList],
    now: datetime | None,
) -> Verdict:
    try:
        doc: Presentation = load(Presentation, raw)
        router_key = doc.router_key.key()
    except (FederationDocumentError, FederationSignatureError) as exc:
        return Verdict(
            identity_verified=False,
            membership="invalid",
            problems=["document_invalid"],
            detail=str(exc),
        )

    verdict = Verdict(
        identity_verified=False,
        router_fingerprint=router_key.fingerprint,
        router_name=doc.router_name,
    )

    def refuse(code: str) -> Verdict:
        verdict.problems.append(code)
        verdict.membership = "invalid"
        return verdict

    if not hmac.compare_digest(doc.nonce, challenge.nonce) or not hmac.compare_digest(
        doc.verifier, challenge.verifier
    ):
        return refuse("challenge_mismatch")
    if now is None:
        return refuse("clock_untrusted")
    if now > _time(challenge.expires_at):
        return refuse("challenge_expired")
    if abs(now - _time(doc.issued_at)) > PRESENTATION_MAX_SKEW:
        return refuse("clock_skew")
    try:
        router_key.verify(LABEL_PRESENTATION, canonical(doc.body()), doc.signature)
    except FederationSignatureError:
        return refuse("presentation_signature_invalid")
    verdict.identity_verified = True

    seen: set[str] = set()
    for passport in doc.passports:
        if passport.fleet_fingerprint in seen:
            return refuse("passport_duplicate_fleet")
        seen.add(passport.fleet_fingerprint)
        verdict.memberships.append(
            _judge_passport(passport, router_key.fingerprint, anchors, revocations, now)
        )
    valid = [m for m in verdict.memberships if m.status == "valid"]
    attested = next((m.router_name for m in valid if m.router_name), None)
    verdict.attested_name = attested
    if attested and attested != doc.router_name:
        verdict.warnings.append("router_name_differs")
    if any(m.official and m.revocation == "current" for m in valid):
        verdict.membership = "official"
    elif valid:
        if any(m.official for m in valid):
            verdict.warnings.append("official_revocation_unknown")
        verdict.membership = "trusted_fleet"
    elif any(m.status == "unknown_fleet" for m in verdict.memberships):
        verdict.membership = "unknown_fleet"
    elif verdict.memberships:
        verdict.membership = "invalid"
    else:
        verdict.membership = "none"
        verdict.warnings.append("no_passport")
    return verdict
