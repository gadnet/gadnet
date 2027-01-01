from __future__ import annotations

import copy
import hmac
import json
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..certificates.utils import _write_file_privileged
from ..core.clock_floor import trustworthy_now
from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger
from . import keystore as K
from . import protocol as P
from . import signer as SG
from .crypto import (
    FederationCryptoUnavailable,
    FederationSignatureError,
    HybridPublicKey,
    Signer,
    pq_available,
)

logger = get_module_logger(__name__)

KEY_FILE = K.KEY_FILE
PASSPORT_FILE = "federation-passport.json"
ANCHORS_FILE = "federation-anchors.json"
REVOCATIONS_FILE = "federation-revocations.json"
TRUSTED_FILE = "federation-trusted-routers.json"
RECENT_VERDICT_SECONDS = 900
CONFIRM_TAIL_CHARS = 32
MIN_OFFER_FLOORS = 1024
MAX_SUSPENDED = 64
MAX_RETIRED_PER_ROUTER = 16
_TERMS_KEYS = (
    "offered",
    "allowed_zones",
    "relay",
    "terms_changed_at",
    "offer_number",
    "received_offer",
    "received_at",
    "approved_names",
)
_KEY_KEYS = ("name_prefix", "own_prefix", "retired_keys", "key_rotated_at")

_lock = threading.RLock()
_challenges: dict[str, tuple[P.Challenge, float]] = {}
_recent: dict[str, tuple[P.Verdict, float]] = {}


class FederationError(ValueError):

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def state_dir() -> Path:
    return Path(str(_get_system_value("FEDERATION_STATE_DIR", "/etc/gadnet/certs")))


def builtin_anchors_dir() -> Path:
    return Path(
        str(
            _get_system_value(
                "FEDERATION_BUILTIN_ANCHORS_DIR", "/etc/gadnet/federation-anchors"
            )
        )
    )


def _int_setting(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(str(_get_system_value(name, str(default))))
    except (TypeError, ValueError):
        return default
    return min(max(value, low), high)


def challenge_ttl() -> timedelta:
    return timedelta(
        seconds=_int_setting("FEDERATION_CHALLENGE_TTL_SECONDS", 600, 60, 3600)
    )


def max_trusted_routers() -> int:
    return _int_setting("FEDERATION_MAX_TRUSTED_ROUTERS", 256, 1, 2048)


def max_fleets() -> int:
    return _int_setting("FEDERATION_MAX_FLEETS", 32, 1, P.MAX_CHALLENGE_FLEETS)


def max_passports() -> int:
    return _int_setting("FEDERATION_MAX_PASSPORTS", 16, 1, 64)


def max_offer_floors() -> int:
    return max(MIN_OFFER_FLOORS, 4 * max_trusted_routers())


def router_name() -> str:
    try:
        from ..core.config import router_hostname

        name = str(router_hostname()).strip()
    except Exception:  # noqa: BLE001
        name = ""
    return (name or "gadnet")[:64]


def _now() -> datetime | None:
    return trustworthy_now(datetime.now(UTC))


def _path(name: str) -> Path:
    return state_dir() / name


def _read_json(name: str, default: Any) -> Any:
    try:
        return json.loads(_path(name).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        logger.warning("Federation file %s unreadable (%s)", name, type(exc).__name__)
        return default


def _write_json(name: str, value: Any) -> None:
    data = json.dumps(value, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    _write_file_privileged(str(_path(name)), data, mode="644", max_size=4 * 1024 * 1024)
    with _lock:
        _memo.clear()
    _mark_overlay_dirty("federation state")


def _mark_overlay_dirty(reason: str) -> None:
    try:
        from ..infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

        schedule_lbu_commit_debounced(reason=reason)
    except Exception as exc:  # noqa: BLE001
        logger.debug("lbu commit not scheduled: %s", exc)


async def persist_key_change() -> bool:
    try:
        from ..infrastructure.system.lbu_debounce import flush_lbu_commit_now

        return bool(await flush_lbu_commit_now(reason="federation key rotation"))
    except Exception as exc:  # noqa: BLE001
        logger.warning("lbu commit after the federation key rotation failed: %s", exc)
        return False


_memo: dict[str, tuple[tuple[Any, ...], Any]] = {}


def _stamp(*paths: Path) -> tuple[Any, ...]:
    marks: list[tuple[str, int | None, int | None]] = []
    for path in paths:
        try:
            info = path.stat()
            marks.append((str(path), info.st_mtime_ns, info.st_size))
        except OSError:
            marks.append((str(path), None, None))
    return tuple(marks)


def _builtin_files() -> list[Path]:
    try:
        return sorted(builtin_anchors_dir().glob("*.json"))
    except OSError:
        return []


def _anchor_stamp() -> tuple[Any, ...]:
    return _stamp(_path(ANCHORS_FILE), builtin_anchors_dir(), *_builtin_files())


def _memoised(name: str, stamp: tuple[Any, ...], build: Any) -> Any:
    with _lock:
        hit = _memo.get(name)
        if hit is not None and hit[0] == stamp:
            return hit[1]
    value = build()
    with _lock:
        _memo[name] = (stamp, value)
    return value


def _load_key() -> Signer | None:
    try:
        return SG.current()
    except SG.SignerUnavailable as exc:
        raise FederationSignatureError(f"federation signer: {exc.code}") from exc


def ensure_key() -> Signer:
    with _lock:
        existed = own_fingerprint() is not None
        try:
            key = SG.ensure()
            if not existed:
                _mark_overlay_dirty("federation key created")
        except SG.SignerUnavailable as exc:
            if exc.code == "pq_unavailable":
                raise FederationCryptoUnavailable(exc.code) from exc
            raise FederationError("signer_unavailable", exc.code) from exc
        return key


def own_fingerprint() -> str | None:
    try:
        return str(SG.state().get("fingerprint") or "") or None
    except SG.SignerUnavailable:
        return None


def own_history() -> dict[str, Any]:
    try:
        history = SG.state().get("history")
    except SG.SignerUnavailable:
        return {}
    return history if isinstance(history, dict) else {}


def _own_retired_keys() -> dict[str, HybridPublicKey]:
    result: dict[str, HybridPublicKey] = {}
    for raw in own_history().get("links") or []:
        try:
            link = K.verify_link(raw)
        except K.SuccessionError:
            continue
        result[link.old] = link.old_key
    return result


def own_succession(known: str) -> list[dict[str, Any]]:
    return K.chain_from(own_history(), known)


def normalise_fingerprint(value: str) -> str:
    cleaned = "".join(ch for ch in value.lower() if ch in "0123456789abcdef")
    if len(cleaned) != 64:
        raise FederationError("fingerprint_format")
    return cleaned


def _builtin_anchors() -> list[P.TrustedAnchor]:
    found: list[P.TrustedAnchor] = []
    for file in _builtin_files():
        try:
            anchor: P.FleetAnchor = P.load(P.FleetAnchor, file.read_bytes())
            anchor.verify_self()
        except (OSError, P.FederationDocumentError, FederationSignatureError) as exc:
            logger.warning("Ignoring built-in fleet anchor %s: %s", file.name, exc)
            continue
        found.append(P.TrustedAnchor(anchor=anchor, official=True))
    return found


def _stored_anchors() -> list[P.TrustedAnchor]:
    stored: list[P.TrustedAnchor] = []
    for raw in _read_json(ANCHORS_FILE, []):
        try:
            anchor: P.FleetAnchor = P.load(P.FleetAnchor, raw)
            anchor.verify_self()
        except (P.FederationDocumentError, FederationSignatureError):
            continue
        stored.append(P.TrustedAnchor(anchor=anchor, official=False))
    return stored


def anchors() -> dict[str, P.TrustedAnchor]:

    def build() -> dict[str, P.TrustedAnchor]:
        result: dict[str, P.TrustedAnchor] = {}
        for item in _stored_anchors() + _builtin_anchors():
            result[item.anchor.fingerprint] = item
        return result

    return dict(_memoised("anchors", _anchor_stamp(), build))


def add_anchor(raw: str, confirm_fingerprint: str) -> P.TrustedAnchor:
    try:
        anchor: P.FleetAnchor = P.load(P.FleetAnchor, raw)
        anchor.verify_self()
    except (P.FederationDocumentError, FederationSignatureError) as exc:
        raise FederationError("anchor_invalid", str(exc)) from exc
    if normalise_fingerprint(confirm_fingerprint) != anchor.fingerprint:
        raise FederationError("fingerprint_mismatch")
    with _lock:
        current = anchors()
        if anchor.fingerprint in current:
            raise FederationError("anchor_exists")
        stored = [a.anchor for a in _stored_anchors()]
        if len(stored) >= max_fleets():
            raise FederationError("anchor_limit")
        stored.append(anchor)
        _write_json(ANCHORS_FILE, [a.model_dump(mode="json") for a in stored])
    return P.TrustedAnchor(anchor=anchor, official=False)


def remove_anchor(fingerprint: str) -> None:
    fingerprint = normalise_fingerprint(fingerprint)
    with _lock:
        if any(a.anchor.fingerprint == fingerprint for a in _builtin_anchors()):
            raise FederationError("anchor_builtin")
        stored = [a.anchor for a in _stored_anchors()]
        kept = [a for a in stored if a.fingerprint != fingerprint]
        if len(kept) == len(stored):
            raise FederationError("anchor_not_found")
        _write_json(ANCHORS_FILE, [a.model_dump(mode="json") for a in kept])
        lists = _read_json(REVOCATIONS_FILE, {})
        if isinstance(lists, dict) and lists.pop(fingerprint, None) is not None:
            _write_json(REVOCATIONS_FILE, lists)


def revocation_lists() -> dict[str, P.RevocationList]:
    def build() -> dict[str, P.RevocationList]:
        result: dict[str, P.RevocationList] = {}
        trusted = anchors()
        raw = _read_json(REVOCATIONS_FILE, {})
        if not isinstance(raw, dict):
            return result
        for fingerprint, doc in raw.items():
            anchor = trusted.get(fingerprint)
            if anchor is None:
                continue
            try:
                crl: P.RevocationList = P.load(P.RevocationList, doc)
                crl.verify_with(anchor.anchor.fleet_key.key())
            except (P.FederationDocumentError, FederationSignatureError):
                continue
            result[fingerprint] = crl
        return result

    stamp = _anchor_stamp() + _stamp(_path(REVOCATIONS_FILE))
    return dict(_memoised("revocations", stamp, build))


def import_revocations(raw: str) -> P.RevocationList:
    try:
        crl: P.RevocationList = P.load(P.RevocationList, raw)
    except P.FederationDocumentError as exc:
        raise FederationError("revocations_invalid", str(exc)) from exc
    with _lock:
        anchor = anchors().get(crl.fleet_fingerprint)
        if anchor is None:
            raise FederationError("anchor_not_found")
        try:
            crl.verify_with(anchor.anchor.fleet_key.key())
        except FederationSignatureError as exc:
            raise FederationError("revocations_invalid", str(exc)) from exc
        previous = revocation_lists().get(crl.fleet_fingerprint)
        if previous is not None and crl.number <= previous.number:
            raise FederationError("revocations_older")
        stored = _read_json(REVOCATIONS_FILE, {})
        if not isinstance(stored, dict):
            stored = {}
        stored[crl.fleet_fingerprint] = crl.model_dump(mode="json")
        _write_json(REVOCATIONS_FILE, stored)
    return crl


def passports() -> list[P.Passport]:
    raw = _read_json(PASSPORT_FILE, [])
    if not isinstance(raw, list):
        return []
    result: list[P.Passport] = []
    for item in raw:
        try:
            result.append(P.load(P.Passport, item))
        except P.FederationDocumentError:
            continue
    return result


def membership_request() -> dict[str, Any]:
    key = ensure_key()
    doc: P.MembershipRequest = P.sign_document(
        P.MembershipRequest,
        key,
        P.LABEL_REQUEST,
        router_key=key.public.to_json(),
        router_name=router_name(),
        created_at=P.iso(datetime.now(UTC)),
    )
    return doc.model_dump(mode="json")


def import_passport(raw: str) -> P.Passport:
    key = ensure_key()
    try:
        doc: P.Passport = P.load(P.Passport, raw)
    except P.FederationDocumentError as exc:
        raise FederationError("passport_invalid", str(exc)) from exc
    if doc.router_fingerprint != key.public.fingerprint:
        raise FederationError("passport_not_ours")
    anchor = anchors().get(doc.fleet_fingerprint)
    if anchor is None:
        raise FederationError("anchor_not_found")
    try:
        doc.verify_with(anchor.anchor.fleet_key.key())
    except FederationSignatureError as exc:
        raise FederationError("passport_invalid", str(exc)) from exc
    now = _now()
    if now is not None and now > datetime.fromisoformat(doc.not_after):
        raise FederationError("passport_expired")
    with _lock:
        held = [p for p in passports() if p.fleet_fingerprint != doc.fleet_fingerprint]
        if len(held) >= max_passports():
            raise FederationError("passport_limit")
        held.append(doc)
        _write_json(PASSPORT_FILE, [p.model_dump(mode="json") for p in held])
    return doc


def remove_passport(fleet_fingerprint: str) -> None:
    fleet_fingerprint = normalise_fingerprint(fleet_fingerprint)
    with _lock:
        held = passports()
        kept = [p for p in held if p.fleet_fingerprint != fleet_fingerprint]
        if len(kept) == len(held):
            raise FederationError("passport_missing")
        _write_json(PASSPORT_FILE, [p.model_dump(mode="json") for p in kept])


def _sweep(now_mono: float) -> None:
    for nonce, (_, expiry) in list(_challenges.items()):
        if expiry <= now_mono:
            _challenges.pop(nonce, None)
    for fp, (_, seen) in list(_recent.items()):
        if now_mono - seen > RECENT_VERDICT_SECONDS:
            _recent.pop(fp, None)


def create_challenge() -> P.Challenge:
    key = ensure_key()
    now = _now()
    if now is None:
        raise FederationError("clock_untrusted")
    ttl = challenge_ttl()
    challenge = P.new_challenge(
        key.public.fingerprint, now, ttl, sorted(anchors())[: max_fleets()]
    )
    with _lock:
        mono = time.monotonic()
        _sweep(mono)
        if len(_challenges) >= 64:
            raise FederationError("too_many_challenges")
        _challenges[challenge.nonce] = (challenge, mono + ttl.total_seconds())
    return challenge


def _answerable(raw_challenge: str) -> tuple[P.Challenge, Signer, datetime]:
    try:
        challenge: P.Challenge = P.load(P.Challenge, raw_challenge)
    except P.FederationDocumentError as exc:
        raise FederationError("challenge_invalid", str(exc)) from exc
    key = ensure_key()
    if challenge.verifier == key.public.fingerprint:
        raise FederationError("challenge_own")
    now = _now()
    if now is None:
        raise FederationError("clock_untrusted")
    if now > datetime.fromisoformat(challenge.expires_at):
        raise FederationError("challenge_expired")
    return challenge, key, now


def challenge_preview(raw_challenge: str) -> dict[str, Any]:
    challenge, _key, _now_ = _answerable(raw_challenge)
    return {
        "verifier": challenge.verifier,
        "expires_at": challenge.expires_at,
        "fleets": len(challenge.fleets),
        "confirm_chars": CONFIRM_TAIL_CHARS,
    }


def present(raw_challenge: str, confirm: str) -> dict[str, Any]:
    challenge, key, now = _answerable(raw_challenge)
    if not confirms_fingerprint(challenge.verifier, confirm):
        raise FederationError("verifier_fingerprint_mismatch")
    return P.present(key, router_name(), passports(), challenge, now).model_dump(
        mode="json"
    )


def verify(raw_presentation: str) -> P.Verdict:
    try:
        nonce = str(P.parse_document(raw_presentation).get("nonce", ""))
    except P.FederationDocumentError as exc:
        raise FederationError("presentation_invalid", str(exc)) from exc
    with _lock:
        _sweep(time.monotonic())
        entry = _challenges.pop(nonce, None)
    if entry is None:
        raise FederationError("challenge_unknown")
    verdict = P.verify_presentation(
        raw_presentation,
        challenge=entry[0],
        anchors=anchors(),
        revocations=revocation_lists(),
        now=_now(),
    )
    if verdict.identity_verified and verdict.router_fingerprint:
        with _lock:
            _recent[verdict.router_fingerprint] = (verdict, time.monotonic())
    return verdict


TRUSTED_FORMAT = 1


def _trusted_body(
    key: Signer,
    routers: list[dict[str, Any]],
    floors: dict[str, int] | None = None,
    suspended: list[dict[str, Any]] | None = None,
) -> dict:
    body: dict[str, Any] = {
        "v": TRUSTED_FORMAT,
        "key": key.public.fingerprint,
        "routers": routers,
    }
    if floors:
        body["offer_floors"] = floors
    if suspended:
        body["suspended"] = suspended
    return body


def _write_trusted(
    routers: list[dict[str, Any]],
    floors: dict[str, int] | None = None,
    suspended: list[dict[str, Any]] | None = None,
) -> None:
    key = ensure_key()
    if floors is None or suspended is None:
        _routers, _integrity, stored_floors, stored_suspended = _trusted_full()
        floors = stored_floors if floors is None else floors
        suspended = stored_suspended if suspended is None else suspended
    body = _trusted_body(key, routers, floors, suspended)
    body["signature"] = key.sign(P.LABEL_TRUSTED, P.canonical(body))
    _write_json(TRUSTED_FILE, body)


def _floors_of(raw: dict[str, Any]) -> dict[str, int]:
    floors = raw.get("offer_floors")
    if not isinstance(floors, dict):
        return {}
    return {
        str(fp): int(n)
        for fp, n in floors.items()
        if isinstance(n, int) and not isinstance(n, bool) and n > 0
    }


def _suspended_of(raw: dict[str, Any]) -> list[dict[str, Any]]:
    items = raw.get("suspended")
    if not isinstance(items, list):
        return []
    return [x for x in items if isinstance(x, dict)][-MAX_SUSPENDED:]


def _verify_trusted(raw: Any) -> tuple[list[dict[str, Any]], str]:
    routers, integrity, _floors, _suspended = _verify_trusted_full(raw)
    return routers, integrity


_Trusted = tuple[list[dict[str, Any]], str, dict[str, int], list[dict[str, Any]]]


def _verify_trusted_full(raw: Any) -> _Trusted:
    if isinstance(raw, list):
        return [], "unsigned", {}, []
    if not isinstance(raw, dict) or raw.get("v") != TRUSTED_FORMAT:
        return [], "invalid", {}, []
    integrity = "ok"
    try:
        key = _load_key()
        if key is None:
            return [], "invalid", {}, []
        public = key.public
        if raw.get("key") != public.fingerprint:
            retired = _own_retired_keys().get(str(raw.get("key") or ""))
            if retired is None:
                return [], "invalid", {}, []
            public, integrity = retired, "stale"
        public.verify(P.LABEL_TRUSTED, P.canonical(raw), raw.get("signature"))
    except (
        OSError,
        ValueError,
        TypeError,
        FederationSignatureError,
        FederationCryptoUnavailable,
    ):
        return [], "invalid", {}, []
    routers = raw.get("routers")
    if not isinstance(routers, list):
        return [], "invalid", {}, []
    return (
        [r for r in routers if isinstance(r, dict)],
        integrity,
        _floors_of(raw),
        _suspended_of(raw),
    )


def _trusted_full() -> _Trusted:
    path = _path(TRUSTED_FILE)

    def build() -> _Trusted:
        if not path.exists():
            return [], "ok", {}, []
        result = _verify_trusted_full(_read_json(TRUSTED_FILE, None))
        if result[1] not in ("ok", "stale"):
            logger.error(
                "Federation trusted-routers file failed its integrity check (%s); "
                "no partner is admitted",
                result[1],
            )
        return result

    routers, integrity, floors, suspended = _memoised(
        "trusted", _stamp(path) + (own_fingerprint(),), build
    )
    return (
        copy.deepcopy(routers),
        "ok" if integrity == "stale" else integrity,
        dict(floors),
        copy.deepcopy(suspended),
    )


def _trusted_state() -> tuple[list[dict[str, Any]], str]:
    routers, integrity, _floors, _suspended = _trusted_full()
    return routers, integrity


def offer_floors() -> dict[str, int]:
    return _trusted_full()[2]


def offer_floor(fingerprint: str) -> int:
    return offer_floors().get(fingerprint, 0)


def suspended_routers() -> list[dict[str, Any]]:
    return _trusted_full()[3]


def trusted_routers() -> list[dict[str, Any]]:
    return _trusted_state()[0]


def trusted_integrity() -> str:
    return _trusted_state()[1]


def routers_for_update(*, start_over: bool = False) -> list[dict[str, Any]]:
    migrate_trusted_routers()
    routers, integrity = _trusted_state()
    if integrity == "ok":
        return routers
    if start_over:
        logger.warning("Starting a new trusted-routers list after a failed check")
        return []
    raise FederationError("trusted_file_invalid")


def migrate_trusted_routers() -> bool:
    with _lock:
        path = _path(TRUSTED_FILE)
        if not path.exists():
            return False
        raw = _read_json(TRUSTED_FILE, None)
        try:
            if _load_key() is None:
                return False
        except (
            OSError,
            ValueError,
            FederationSignatureError,
            FederationCryptoUnavailable,
        ):
            return False
        if isinstance(raw, list):
            _write_trusted([r for r in raw if isinstance(r, dict)], {}, [])
            logger.info(
                "Signed the federation trusted-routers file (%d entries)", len(raw)
            )
            return True
        routers, integrity, floors, suspended = _verify_trusted_full(raw)
        if integrity != "stale":
            return False
        _write_trusted(routers, floors, suspended)
        logger.info("Re-signed the federation trusted-routers file with the new key")
        return True


def confirms_fingerprint(fingerprint: str, typed: str) -> bool:
    cleaned = "".join(ch for ch in typed.lower() if ch in "0123456789abcdef")
    if len(cleaned) < CONFIRM_TAIL_CHARS:
        return False
    return hmac.compare_digest(fingerprint[-len(cleaned) :], cleaned)


def trust_router(
    fingerprint: str, label: str, username: str, confirm: str
) -> dict[str, Any]:
    fingerprint = normalise_fingerprint(fingerprint)
    if not confirms_fingerprint(fingerprint, confirm):
        raise FederationError("router_fingerprint_mismatch")
    label = label.strip()[:64]
    with _lock:
        _sweep(time.monotonic())
        recent = _recent.get(fingerprint)
        if recent is None or not recent[0].identity_verified:
            raise FederationError("router_not_verified")
        verdict = recent[0]
        if verdict.membership == "invalid":
            raise FederationError("router_not_verified")
        current = routers_for_update(start_over=True)
        previous = next((r for r in current if r.get("fingerprint") == fingerprint), {})
        routers = [r for r in current if r.get("fingerprint") != fingerprint]
        if len(routers) >= max_trusted_routers():
            raise FederationError("router_limit")
        entry = {
            "fingerprint": fingerprint,
            "label": label
            or verdict.attested_name
            or verdict.router_name
            or fingerprint[:16],
            "router_name": verdict.router_name,
            "attested_name": verdict.attested_name,
            "membership": verdict.membership,
            "memberships": [
                {
                    "fleet_id": m.fleet_id,
                    "fleet_fingerprint": m.fleet_fingerprint,
                    "fleet_name": m.fleet_name,
                    "role": m.role,
                    "official": m.official,
                    "status": m.status,
                    "serial": m.serial,
                    "not_after": m.not_after,
                }
                for m in verdict.memberships
            ],
            "trusted_at": P.iso(datetime.now(UTC)),
            "trusted_by": username,
        }
        suspended = suspended_routers()
        restored = next(
            (
                x
                for x in suspended
                if fingerprint in (x.get("fingerprint"), x.get("successor"))
            ),
            None,
        )
        source = previous or (restored or {}).get("entry") or {}
        for kept in (*_TERMS_KEYS, *_KEY_KEYS):
            if kept in source:
                entry[kept] = source[kept]
        entry.setdefault("name_prefix", fingerprint[: P.NAME_PREFIX_CHARS])
        own = own_fingerprint() or ""
        entry.setdefault("own_prefix", own[: P.NAME_PREFIX_CHARS])
        routers.append(entry)
        if restored is not None:
            suspended = [x for x in suspended if x is not restored]
        _write_trusted(routers, None, suspended)
        _recent.pop(fingerprint, None)
    return entry


def passport_revocation_problem(entry: dict[str, Any]) -> str | None:
    valid = [
        m
        for m in (entry.get("memberships") or [])
        if isinstance(m, dict)
        and m.get("status") == "valid"
        and m.get("fleet_fingerprint")
        and m.get("serial")
    ]
    if not valid:
        return None
    crls = revocation_lists()
    now = _now()
    for m in valid:
        fleet_fp = str(m["fleet_fingerprint"])
        serial = str(m["serial"])
        crl = crls.get(fleet_fp)
        if crl is not None:
            if crl.is_revoked(serial):
                return "passport_revoked"
            if now is None:
                return "clock_untrusted"
            if now > P._time(crl.next_update):
                return "revocation_stale"
        not_after = m.get("not_after")
        if not_after:
            if now is None:
                return "clock_untrusted"
            try:
                if now > P._time(str(not_after)):
                    return "passport_expired"
            except ValueError:
                return "passport_expired"
    return None


def suspend_router(fingerprint: str, username: str, reason: str = "") -> dict[str, Any]:
    fingerprint = normalise_fingerprint(fingerprint)
    with _lock:
        routers = routers_for_update()
        entry = next((r for r in routers if r.get("fingerprint") == fingerprint), None)
        if entry is None:
            raise FederationError("router_not_found")
        entry["suspended"] = True
        entry["suspended_at"] = P.iso(datetime.now(UTC))
        entry["suspended_by"] = username
        entry["suspended_reason"] = reason.strip()[:120]
        _write_trusted(routers)
    return entry


def resume_router(fingerprint: str) -> dict[str, Any]:
    fingerprint = normalise_fingerprint(fingerprint)
    with _lock:
        routers = routers_for_update()
        entry = next((r for r in routers if r.get("fingerprint") == fingerprint), None)
        if entry is None:
            raise FederationError("router_not_found")
        for key in ("suspended", "suspended_at", "suspended_by", "suspended_reason"):
            entry.pop(key, None)
        _write_trusted(routers)
    return entry


def untrust_router(fingerprint: str) -> None:
    fingerprint = normalise_fingerprint(fingerprint)
    with _lock:
        routers = routers_for_update()
        kept = [r for r in routers if r.get("fingerprint") != fingerprint]
        if len(kept) == len(routers):
            raise FederationError("router_not_found")
        floors = offer_floors()
        gone = next(r for r in routers if r.get("fingerprint") == fingerprint)
        seen = int((gone.get("received_offer") or {}).get("number") or 0)
        if seen > floors.get(fingerprint, 0):
            floors[fingerprint] = seen
            while len(floors) > max_offer_floors():
                floors.pop(next(iter(floors)))
        _write_trusted(kept, floors)


class KeyEvent(FederationError):

    def __init__(self, kind: str, fingerprint: str, label: str) -> None:
        super().__init__("partner_key_" + kind)
        self.kind = kind
        self.fingerprint = fingerprint
        self.label = label


@dataclass(frozen=True)
class Succession:

    known: str
    new: str
    path: tuple[K.Link, ...]


ROTATION_DAYS_MIN = 7
ROTATION_DAYS_MAX = 730


def rotation_days() -> int:
    days = _int_setting("FEDERATION_KEY_ROTATION_DAYS", 0, 0, ROTATION_DAYS_MAX)
    return 0 if days == 0 else max(days, ROTATION_DAYS_MIN)


def set_rotation_policy(mode: str, days: int, agreed: bool) -> dict[str, Any]:
    if mode == "fixed":
        value = "0"
    elif mode == "automatic":
        if not agreed:
            raise FederationError("rotation_not_agreed")
        if not ROTATION_DAYS_MIN <= days <= ROTATION_DAYS_MAX:
            raise FederationError("rotation_days_invalid")
        value = str(days)
    else:
        raise FederationError("rotation_mode")
    from ..core.config import _set_system_value

    _set_system_value("FEDERATION_KEY_ROTATION_DAYS", value)
    _mark_overlay_dirty("federation key rotation policy")
    return key_status()


def _retired_of(entry: dict[str, Any]) -> dict[str, str]:
    raw = entry.get("retired_keys")
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items()}


def retired_owner(fingerprint: str) -> dict[str, Any] | None:
    return next((r for r in trusted_routers() if fingerprint in _retired_of(r)), None)


def _suspend(entry_fp: str, kind: str, successor: str | None = None) -> KeyEvent:
    with _lock:
        routers = routers_for_update()
        entry = next((r for r in routers if r.get("fingerprint") == entry_fp), None)
        label = str((entry or {}).get("label") or entry_fp[:16])
        if entry is not None:
            kept = [r for r in routers if r is not entry]
            floors = offer_floors()
            seen = int((entry.get("received_offer") or {}).get("number") or 0)
            if seen > floors.get(entry_fp, 0):
                floors[entry_fp] = seen
            suspended = [
                x for x in suspended_routers() if x.get("fingerprint") != entry_fp
            ]
            suspended.append(
                {
                    "fingerprint": entry_fp,
                    "label": label,
                    "reason": kind,
                    "successor": successor,
                    "at": P.iso(datetime.now(UTC)),
                    "entry": {
                        k: entry[k]
                        for k in (*_TERMS_KEYS, *_KEY_KEYS)
                        if k in entry and k != "received_offer"
                    },
                }
            )
            _write_trusted(kept, floors, suspended[-MAX_SUSPENDED:])
    logger.warning(
        "Federation partner %s suspended after a key event (%s)", entry_fp[:16], kind
    )
    return KeyEvent(kind, entry_fp, label)


def report_retired_key(fingerprint: str) -> KeyEvent | None:
    owner = retired_owner(fingerprint)
    if owner is None:
        return None
    return _suspend(str(owner["fingerprint"]), "retired_key_used")


def judge_succession(chain: Any, new: str, known: str | None = None) -> Succession:
    routers = trusted_routers()
    by_fp = {str(r.get("fingerprint")): r for r in routers}
    candidates: list[str] = [known] if known else []
    links = chain if isinstance(chain, list) else []
    if len(links) > K.MAX_HISTORY_LINKS:
        raise FederationError("succession_too_long")
    for raw in links:
        try:
            link = K.verify_link(raw)
        except K.SuccessionError:
            continue
        for entry in routers:
            retired = _retired_of(entry)
            if link.old in retired and retired[link.old] != link.new:
                raise _suspend(str(entry["fingerprint"]), "fork", new)
        if not known and link.old in by_fp:
            candidates.append(link.old)
    for candidate in candidates:
        if candidate not in by_fp:
            continue
        try:
            path = K.follow(links, candidate, new)
        except K.SuccessionError as exc:
            raise FederationError("succession_" + exc.code) from exc
        if any(link.reason == "compromised" for link in path):
            raise _suspend(candidate, "compromised", new)
        return Succession(known=candidate, new=new, path=tuple(path))
    raise FederationError("succession_no_path")


def apply_succession(succession: Succession) -> dict[str, Any]:
    with _lock:
        routers = routers_for_update()
        entry = next(
            (r for r in routers if r.get("fingerprint") == succession.known), None
        )
        if entry is None:
            done = next(
                (r for r in routers if r.get("fingerprint") == succession.new), None
            )
            if done is not None:
                return done
            raise FederationError("router_not_found")
        if any(r.get("fingerprint") == succession.new for r in routers):
            raise FederationError("router_exists")
        retired = _retired_of(entry)
        for link in succession.path:
            if link.old in retired and retired[link.old] != link.new:
                raise _suspend(succession.known, "fork", succession.new)
            retired[link.old] = link.new
        entry.setdefault("name_prefix", succession.known[: P.NAME_PREFIX_CHARS])
        entry["retired_keys"] = dict(list(retired.items())[-MAX_RETIRED_PER_ROUTER:])
        entry["fingerprint"] = succession.new
        entry["key_rotated_at"] = P.iso(datetime.now(UTC))
        floors = offer_floors()
        if succession.known in floors:
            floors[succession.new] = max(
                floors.pop(succession.known), floors.get(succession.new, 0)
            )
        _write_trusted(routers, floors)
    logger.info(
        "Federation partner %s rotated its key to %s",
        succession.known[:16],
        succession.new[:16],
    )
    return entry


async def announce_key_event(event: KeyEvent) -> None:
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_event(
            "federation_partner_key_event",
            username="system",
            details={
                "kind": event.kind,
                "router": event.fingerprint[:16],
                "label": event.label,
            },
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Federation key event audit failed (%s)", type(exc).__name__)
    from ..infrastructure.notifications.dispatch import notify_admin_alert

    await notify_admin_alert(
        "federation_key",
        event_key=f"{event.fingerprint[:16]}:{event.kind}",
        title="Trusted router suspended",
        body=(
            f"{event.label}: its key may have been stolen ({event.kind}). "
            "Verify the router again in Federation."
        ),
        severity="high",
        url="/admin/federation",
    )


def rotate_key(reason: str) -> dict[str, Any]:
    if reason not in K.REASONS:
        raise FederationError("rotation_reason")
    if _now() is None:
        raise FederationError("clock_untrusted")
    with _lock:
        ensure_key()
        own = own_fingerprint() or ""
        routers = routers_for_update()
        missing = [r for r in routers if not r.get("own_prefix")]
        for entry in missing:
            entry["own_prefix"] = own[: P.NAME_PREFIX_CHARS]
        if missing:
            _write_trusted(routers)
        try:
            SG.rotate(reason)
        except SG.SignerUnavailable as exc:
            raise FederationError("signer_unavailable", exc.code) from exc
        _memo.clear()
        migrate_trusted_routers()
    logger.warning(
        "Federation key rotated (%s): %s -> %s",
        reason,
        own[:16],
        (own_fingerprint() or "")[:16],
    )
    return key_status()


def key_status() -> dict[str, Any]:
    try:
        state = SG.state()
    except SG.SignerUnavailable as exc:
        return {"available": False, "error": exc.code}
    history = state.get("history") if isinstance(state.get("history"), dict) else {}
    days = rotation_days()
    last = history.get("rotated_at") or history.get("created_at")
    due = None
    if days and last:
        try:
            due = P.iso(datetime.fromisoformat(str(last)) + timedelta(days=days))
        except ValueError:
            due = None
    return {
        "available": True,
        "fingerprint": state.get("fingerprint"),
        "origin": history.get("origin"),
        "created_at": history.get("created_at"),
        "rotated_at": history.get("rotated_at"),
        "last_reason": history.get("last_reason"),
        "rotations": len(history.get("links") or []),
        "legacy_exposed": bool(history.get("legacy_exposed")),
        "rotation_mode": "automatic" if days else "fixed",
        "rotation_days": days,
        "next_rotation": due,
        "custody": SG.custody(),
    }


def rotate_if_due() -> bool:
    status = key_status()
    if not status.get("available") or not status.get("fingerprint"):
        return False
    due = status.get("next_rotation")
    now = _now()
    if not due or now is None or now < datetime.fromisoformat(str(due)):
        return False
    rotate_key("routine")
    return True


def _anchor_summary(item: P.TrustedAnchor, crls: dict[str, P.RevocationList]) -> dict:
    crl = crls.get(item.anchor.fingerprint)
    return {
        "fleet_id": item.anchor.fleet_id,
        "name": item.anchor.name,
        "fingerprint": item.anchor.fingerprint,
        "official": item.official,
        "revocations": (
            {
                "number": crl.number,
                "issued_at": crl.issued_at,
                "next_update": crl.next_update,
                "revoked": len(crl.revoked),
            }
            if crl
            else None
        ),
    }


def summary() -> dict[str, Any]:
    from . import terms

    available = pq_available()
    key: Signer | None = None
    error: str | None = None
    if available:
        try:
            key = _load_key()
        except (OSError, FederationSignatureError, FederationCryptoUnavailable) as exc:
            error = type(exc).__name__
    crls = revocation_lists()
    now = _now()
    if available and key is not None:
        migrate_trusted_routers()
    routers, integrity = _trusted_state()
    key_fp = key.public.fingerprint if key else None
    known = anchors()
    held = []
    for own in passports():
        trusted = known.get(own.fleet_fingerprint)
        held.append(
            {
                "fleet_id": own.fleet_id,
                "fleet_fingerprint": own.fleet_fingerprint,
                "fleet_name": trusted.anchor.name if trusted else None,
                "official": bool(trusted and trusted.official),
                "role": own.role,
                "serial": own.serial,
                "not_before": own.not_before,
                "not_after": own.not_after,
                "expired": bool(now and now > datetime.fromisoformat(own.not_after)),
                "matches_key": own.router_fingerprint == key_fp,
            }
        )
    return {
        "pq_available": available,
        "algorithms": ["Ed25519 (RFC 8032)", "ML-DSA-65 (FIPS 204)"],
        "clock_trusted": now is not None,
        "confirm_chars": CONFIRM_TAIL_CHARS,
        "router": {
            "name": router_name(),
            "fingerprint": key_fp,
            "key_error": error,
        },
        "passports": held,
        "fleets": [_anchor_summary(a, crls) for a in known.values()],
        "trusted_routers": [
            terms.public_view(r, own_fingerprint=key_fp) for r in routers
        ],
        "suspended_routers": [
            {k: x.get(k) for k in ("fingerprint", "label", "reason", "successor", "at")}
            for x in suspended_routers()
        ],
        "key": key_status() if available else {"available": False},
        "trusted_integrity": integrity,
        "zones": terms.usable_zones(),
    }
