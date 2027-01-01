#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import secrets
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from ..auth.security_lock import security_lock
from ..core.config import _get_system_value
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_PAIR_PREFIX = "browser:pair_code:"
_PAIR_CLAIM_PREFIX = "browser:pair_claim:"
_SESSION_PREFIX = "browser:session:"
_DNS_ADDRESS_SCAN_COUNT = 1024
_BY_USER_PREFIX = "browser:sessions_by_user:"
_BY_THUMBPRINT_PREFIX = "browser:session_by_thumbprint:"
_TOKEN_PREFIX = "browser:token:"
_TOKEN_IP_PREFIX = "browser:token_ip:"
_SESSION_TOKENS_PREFIX = "browser:session_tokens:"
_NONCE_PREFIX = "browser:dpop_nonce:"
_NONCE_RECENT_PREFIX = "browser:dpop_nonce_recent:"
_JTI_PREFIX = "browser:dpop_jti:"
_SEEN_PREFIX = "browser:session_seen:"
_VAULT_PREFIX = "browser:vault:"
_REVOKED_MARK_PREFIX = "browser:session_revoked:"
_VAULT_KEY_BYTES = 32

_PAIR_CLAIM_TTL_SECONDS = 120
_NONCE_GRACE_SECONDS = 600


class PairingRefused(ValueError):
    pass


class DPoPNonceRequired(ValueError):
    pass


class TokenAddressMismatch(Exception):
    pass


def _int_setting(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(_get_system_value(name, default, int))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(value, hi))


def pair_code_ttl_seconds() -> int:
    return _int_setting("BROWSER_PAIR_CODE_TTL_SECONDS", 60, 15, 600)


def token_ttl_seconds() -> int:
    return _int_setting("BROWSER_TOKEN_TTL_SECONDS", 900, 300, 24 * 3600)


def token_bind_ip_enabled() -> bool:
    raw = str(_get_system_value("BROWSER_TOKEN_BIND_IP", "true")).strip().lower()
    return raw not in ("false", "0", "no", "off")


def normalise_client_ip(ip: str | None) -> str | None:
    import ipaddress

    text = (ip or "").strip()
    if not text:
        return None
    try:
        addr = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def dpop_skew_seconds() -> int:
    return _int_setting("BROWSER_DPOP_SKEW_SECONDS", 60, 5, 600)


def policy_poll_seconds() -> int:
    return _int_setting("BROWSER_POLICY_POLL_SECONDS", 300, 30, 86400)


def live_tokens_per_session() -> int:
    return _int_setting("BROWSER_TOKENS_PER_SESSION", 2, 1, 10)


def revoked_session_retention_seconds() -> int:
    return _int_setting(
        "BROWSER_REVOKED_SESSION_RETENTION_SECONDS", 7 * 86400, 3600, 90 * 86400
    )


def redirect_schemes() -> list[str]:
    raw = str(_get_system_value("BROWSER_REDIRECT_SCHEMES", "gadnet-browser"))
    out: list[str] = []
    for part in raw.split(","):
        scheme = part.strip().lower()
        if scheme and scheme not in out:
            out.append(scheme)
    return out


REDIRECT_HOSTS = ("paired", "unlocked")
PAIR_REDIRECT_SCHEME = "pl.gadnet.browser"
_PAIR_REDIRECT_RE = re.compile(
    rf"{re.escape(PAIR_REDIRECT_SCHEME)}:/(paired|unlocked)/[A-Za-z0-9_-]{{16,64}}"
)
_REDIRECT_STATE_RE = re.compile(r"^/[A-Za-z0-9_-]{16,64}$")


def validate_redirect_uri(uri: str | None) -> bool:
    if not uri or len(uri) > 512:
        return False
    if _PAIR_REDIRECT_RE.fullmatch(uri):
        return True
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    if parts.scheme == PAIR_REDIRECT_SCHEME or parts.scheme not in redirect_schemes():
        return False
    if parts.fragment or parts.query or parts.username or parts.password:
        return False
    if "?" in uri or "#" in uri:
        return False
    if parts.netloc not in REDIRECT_HOSTS:
        return False
    if parts.path and not _REDIRECT_STATE_RE.match(parts.path):
        return False
    return True


def redirect_purpose(uri: str) -> str:
    app_redirect = _PAIR_REDIRECT_RE.fullmatch(uri)
    if app_redirect:
        return "unlock" if app_redirect[1] == "unlocked" else "pair"
    try:
        return "unlock" if urlsplit(uri).netloc == "unlocked" else "pair"
    except ValueError:
        return "pair"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


_VERIFIER_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def valid_code_verifier(verifier: str) -> bool:
    return 43 <= len(verifier) <= 128 and set(verifier) <= _VERIFIER_CHARS


def pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    import json

    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def jwk_matches_thumbprint(jwk: dict[str, Any], thumbprint: str) -> bool:
    if not _valid_app_jwk(jwk):
        return False
    return hmac.compare_digest(jwk_thumbprint(jwk), thumbprint)


def _valid_app_jwk(jwk: Any) -> bool:
    if not isinstance(jwk, dict):
        return False
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return False
    x, y = jwk.get("x"), jwk.get("y")
    if not isinstance(x, str) or not isinstance(y, str):
        return False
    if not (40 <= len(x) <= 44 and 40 <= len(y) <= 44):
        return False
    if "d" in jwk:
        return False
    return True


def valid_app_jwk(jwk: Any) -> bool:
    return _valid_app_jwk(jwk)


def _now() -> datetime:
    return datetime.now(UTC)


KEY_PROTECTIONS = ("tpm", "software", "keystore")


def normalise_key_protection(value: Any) -> str | None:
    if isinstance(value, str) and value.strip().lower() in KEY_PROTECTIONS:
        return value.strip().lower()
    return None


async def issue_pair_code(
    *,
    username: str,
    user_uuid: str,
    code_challenge: str,
    redirect_uri: str,
    device_label: str,
    method: str = "passkey",
    profile_code_revision: str | None = None,
    remote_profile_session: str | None = None,
    mobile_passkey_only: bool = False,
) -> tuple[str, int]:
    ttl = pair_code_ttl_seconds()
    code = secrets.token_urlsafe(32)
    await db.set(
        f"{_PAIR_PREFIX}{_sha256_hex(code)}",
        {
            "username": username,
            "user_uuid": user_uuid,
            "code_challenge": code_challenge,
            "redirect_uri": redirect_uri,
            "device_label": device_label[:64],
            "method": method,
            "profile_code_revision": profile_code_revision,
            "mobile_passkey_only": mobile_passkey_only is True and method == "passkey",
            **(
                {"remote_profile_session": remote_profile_session}
                if remote_profile_session
                else {}
            ),
            "issued_at": _now().isoformat(),
        },
        expire=ttl,
    )
    _logger.info("browser pair code issued for %s (%s, ttl=%ss)", username, method, ttl)
    return code, ttl


_APPROVAL_PREFIX = "browser:pair_approval:"
_APPROVAL_CLAIM_PREFIX = "browser:pair_approval_claim:"


def pair_approval_ttl_seconds() -> int:
    return _int_setting("BROWSER_PAIR_APPROVAL_TTL_SECONDS", 120, 30, 600)


async def create_pair_approval(
    *,
    binding: str,
    username: str,
    user_uuid: str,
    code_challenge: str,
    redirect_uri: str,
    device_label: str,
    method: str,
    mobile_code_choice: bool = False,
    mobile_passkey_only: bool = False,
) -> tuple[str, int]:
    if not binding:
        raise PairingRefused("no_binding")
    ttl = pair_approval_ttl_seconds()
    approval = secrets.token_urlsafe(32)
    await db.set(
        f"{_APPROVAL_PREFIX}{_sha256_hex(approval)}",
        {
            "binding": _sha256_hex(binding),
            "username": username,
            "user_uuid": user_uuid,
            "code_challenge": code_challenge,
            "redirect_uri": redirect_uri,
            "device_label": device_label[:64],
            "method": method,
            "mobile_code_choice": mobile_code_choice is True and method == "passkey",
            "mobile_passkey_only": mobile_passkey_only is True and method == "passkey",
            "issued_at": _now().isoformat(),
        },
        expire=ttl,
    )
    return approval, ttl


async def _approval_record(
    approval: str, binding: str | None
) -> tuple[str, dict[str, Any]]:
    if not approval or len(approval) > 128 or not binding:
        raise PairingRefused("invalid")
    digest = _sha256_hex(approval)
    record = await db.get(f"{_APPROVAL_PREFIX}{digest}")
    if not isinstance(record, dict):
        raise PairingRefused("invalid")
    if not hmac.compare_digest(str(record.get("binding") or ""), _sha256_hex(binding)):
        raise PairingRefused("invalid")
    return digest, record


async def consume_pair_approval(approval: str, binding: str | None) -> dict[str, Any]:
    digest, record = await _approval_record(approval, binding)
    if not await db.set_nx(
        f"{_APPROVAL_CLAIM_PREFIX}{digest}", "1", expire=_PAIR_CLAIM_TTL_SECONDS
    ):
        raise PairingRefused("invalid")
    await db.delete(f"{_APPROVAL_PREFIX}{digest}")
    return record


async def discard_pair_approval(
    approval: str, binding: str | None
) -> dict[str, Any] | None:
    try:
        digest, record = await _approval_record(approval, binding)
    except PairingRefused:
        return None
    await db.delete(f"{_APPROVAL_PREFIX}{digest}")
    return record


async def redeem_pair_code(
    *,
    code: str,
    code_verifier: str,
    app_public_key_jwk: dict[str, Any],
    ip: str | None,
    device_label: str | None = None,
    key_protection: str | None = None,
) -> dict[str, Any]:
    if not _valid_app_jwk(app_public_key_jwk):
        raise PairingRefused("invalid_key")
    key_thumbprint = jwk_thumbprint(app_public_key_jwk)
    record = await _claim_pair_code(
        code, code_verifier, app_key_thumbprint=key_thumbprint
    )

    if record.get("remote_profile_session"):
        raise PairingRefused("invalid_remote_profile_request")

    from .profile_code import verify_revision

    try:
        await verify_revision(db, record)
    except ValueError as exc:
        raise PairingRefused(str(exc)) from exc

    row = await db.get_user_by_username(str(record.get("username") or ""))
    if (
        not row
        or not row.get("is_active", True)
        or str(record.get("user_uuid") or "")
        != str(row.get("uuid") or record["username"])
    ):
        raise PairingRefused("user_unavailable")

    session = await create_session(
        username=str(record["username"]),
        user_uuid=str(record.get("user_uuid") or row.get("uuid") or record["username"]),
        app_public_key_jwk=app_public_key_jwk,
        device_label=(device_label or record.get("device_label") or "GADNET Browser")[
            :64
        ],
        ip=ip,
        key_protection=key_protection,
        profile_code_required=not record.get("mobile_passkey_only", False),
    )
    await db.set(
        f"{_PAIR_CLAIM_PREFIX}{_sha256_hex(code)}",
        {
            "code_challenge": str(record.get("code_challenge") or ""),
            "session_id": session.get("session_id"),
            "key_thumbprint": key_thumbprint,
        },
        expire=_PAIR_CLAIM_TTL_SECONDS,
    )
    return session


_ENROL_PREFIX = "browser:enrol_code:"
_ENROL_BY_USER_PREFIX = "browser:enrol_code_by_user:"
_ENROL_CLAIM_PREFIX = "browser:enrol_claim:"
_ENROL_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ENROL_LENGTH = 12


def enrol_code_ttl_seconds() -> int:
    return _int_setting("BROWSER_ENROL_CODE_TTL_SECONDS", 900, 60, 86400)


def normalise_enrol_code(code: str | None) -> str:
    text = (code or "").upper().replace("-", "").replace(" ", "")
    return text.translate(str.maketrans({"I": "1", "L": "1", "O": "0"}))


async def issue_enrol_code(*, username: str, user_uuid: str) -> tuple[str, int]:
    ttl = enrol_code_ttl_seconds()
    raw = "".join(secrets.choice(_ENROL_ALPHABET) for _ in range(_ENROL_LENGTH))
    digest = _sha256_hex(raw)
    previous = await db.get(f"{_ENROL_BY_USER_PREFIX}{username}")
    if isinstance(previous, str) and previous:
        await db.delete(f"{_ENROL_PREFIX}{previous}")
    await db.set(
        f"{_ENROL_PREFIX}{digest}",
        {"username": username, "user_uuid": user_uuid, "issued_at": _now().isoformat()},
        expire=ttl,
    )
    await db.set(f"{_ENROL_BY_USER_PREFIX}{username}", digest, expire=ttl)
    _logger.info("browser pairing code issued for %s (ttl=%ss)", username, ttl)
    return "-".join(raw[i : i + 4] for i in range(0, _ENROL_LENGTH, 4)), ttl


async def void_enrol_code(username: str, *, strict: bool = False) -> None:
    pointer = f"{_ENROL_BY_USER_PREFIX}{username}"
    if strict:
        (digest,) = await db.mget_confirmed_records([pointer])
        if digest is not None and (
            not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise RuntimeError("Browser pairing pointer is invalid")
        if digest and await db.delete_confirmed(f"{_ENROL_PREFIX}{digest}") is not True:
            raise RuntimeError("Browser pairing code withdrawal incomplete")
        if await db.delete_confirmed(pointer) is not True:
            raise RuntimeError("Browser pairing pointer withdrawal incomplete")
        return

    digest = await db.get(pointer)
    if isinstance(digest, str) and digest:
        await db.delete(f"{_ENROL_PREFIX}{digest}")
    await db.delete(pointer)


async def redeem_enrol_code(
    *,
    code: str,
    app_public_key_jwk: dict[str, Any],
    ip: str | None,
    device_label: str | None = None,
    key_protection: str | None = None,
) -> dict[str, Any]:
    if not _valid_app_jwk(app_public_key_jwk):
        raise PairingRefused("invalid_key")
    record = await _claim_enrol_code(code)
    from .profile_code import verify_revision

    try:
        await verify_revision(db, record)
    except ValueError as exc:
        raise PairingRefused(str(exc)) from exc
    username = str(record.get("username") or "")

    row = await db.get_user_by_username(username)
    if (
        not row
        or not row.get("is_active", True)
        or str(record.get("user_uuid") or "") != str(row.get("uuid") or username)
    ):
        raise PairingRefused("user_unavailable")
    return await create_session(
        username=username,
        user_uuid=str(record.get("user_uuid") or row.get("uuid") or username),
        app_public_key_jwk=app_public_key_jwk,
        device_label=(device_label or "GADNET Browser")[:64],
        ip=ip,
        key_protection=key_protection,
    )


async def _claim_pair_code(
    code: str, code_verifier: str, *, app_key_thumbprint: str | None = None
) -> dict[str, Any]:
    if not code or len(code) > 256 or not valid_code_verifier(code_verifier or ""):
        raise PairingRefused("invalid")
    digest = _sha256_hex(code)
    record = await db.get(f"{_PAIR_PREFIX}{digest}")
    if not isinstance(record, dict):
        await _pair_code_reused(digest, code_verifier, app_key_thumbprint)
        raise PairingRefused("invalid")
    expected = str(record.get("code_challenge") or "")
    if not hmac.compare_digest(pkce_challenge(code_verifier), expected):
        raise PairingRefused("invalid")
    claimed = await db.set_nx(
        f"{_PAIR_CLAIM_PREFIX}{digest}",
        {"code_challenge": expected},
        expire=_PAIR_CLAIM_TTL_SECONDS,
    )
    if not claimed:
        await _pair_code_reused(digest, code_verifier, app_key_thumbprint)
        raise PairingRefused("invalid")
    await db.delete(f"{_PAIR_PREFIX}{digest}")
    return record


async def _pair_code_reused(
    digest: str, code_verifier: str, app_key_thumbprint: str | None = None
) -> None:
    try:
        claim = await db.get(f"{_PAIR_CLAIM_PREFIX}{digest}")
        if not isinstance(claim, dict):
            return
        expected = str(claim.get("code_challenge") or "")
        if not expected or not hmac.compare_digest(
            pkce_challenge(code_verifier), expected
        ):
            return
        session_id = claim.get("session_id")
        bound = str(claim.get("key_thumbprint") or "")
        if (
            session_id
            and bound
            and app_key_thumbprint
            and hmac.compare_digest(bound, app_key_thumbprint)
        ):
            _logger.info(
                "browser pair code retried by the app it paired - session kept"
            )
            return
        _logger.warning(
            "browser pair code reused with its verifier%s",
            " - revoking the session it produced" if session_id else "",
        )
        if session_id:
            await revoke_session(str(session_id), reason="pair_code_reused")
    except Exception as exc:  # noqa: BLE001
        _logger.warning("pair code reuse handling failed: %s", exc)


async def _claim_enrol_code(code: str) -> dict[str, Any]:
    raw = normalise_enrol_code(code)
    if len(raw) != _ENROL_LENGTH or any(c not in _ENROL_ALPHABET for c in raw):
        raise PairingRefused("invalid")
    digest = _sha256_hex(raw)
    record = await db.get(f"{_ENROL_PREFIX}{digest}")
    if not isinstance(record, dict):
        raise PairingRefused("invalid")
    if not await db.set_nx(
        f"{_ENROL_CLAIM_PREFIX}{digest}", "1", expire=_PAIR_CLAIM_TTL_SECONDS
    ):
        raise PairingRefused("invalid")
    await db.delete(f"{_ENROL_PREFIX}{digest}")
    await db.delete(f"{_ENROL_BY_USER_PREFIX}{record.get('username') or ''}")
    return record


async def vault_key(username: str) -> str:
    if not username:
        raise PairingRefused("user_unavailable")
    key = f"{_VAULT_PREFIX}{username}"
    record = await db.get(key)
    if not (isinstance(record, dict) and record.get("key")):
        await db.set_nx(
            key,
            {
                "key": _b64url(secrets.token_bytes(_VAULT_KEY_BYTES)),
                "created_at": _now().isoformat(),
            },
        )
        record = await db.get(key)
    if not (isinstance(record, dict) and record.get("key")):
        raise PairingRefused("vault_unavailable")
    return str(record["key"])


def household_managed(row: dict[str, Any] | None) -> bool:
    if not isinstance(row, dict):
        return False
    roles = row.get("policy_roles")
    return isinstance(roles, list) and any(
        isinstance(r, str) and r.strip() for r in roles
    )


async def guardian_code_opens_vault(username: str) -> bool:
    return household_managed(await db.get_user_by_username(username))


async def unlock_vault(
    *,
    session: dict[str, Any],
    code: str | None = None,
    code_verifier: str | None = None,
    enrol_code: str | None = None,
) -> str:
    if enrol_code:
        record = await _claim_enrol_code(enrol_code)
    else:
        record = await _claim_pair_code(code or "", code_verifier or "")
    if record.get("remote_profile_session") and record[
        "remote_profile_session"
    ] != session.get("session_id"):
        raise PairingRefused("wrong_app_key")
    if (
        record.get("mobile_passkey_only")
        and session.get("profile_code_required") is not False
    ):
        raise PairingRefused("profile_code_required")
    from .profile_code import verify_revision

    try:
        await verify_revision(db, record)
    except ValueError as exc:
        raise PairingRefused(str(exc)) from exc
    username = str(session.get("username") or "")
    if not username or not hmac.compare_digest(
        str(record.get("username") or ""), username
    ):
        raise PairingRefused("other_person")
    row = await db.get_user_by_username(username)
    if (
        not row
        or not row.get("is_active", True)
        or str(record.get("user_uuid") or "") != str(row.get("uuid") or username)
        or str(session.get("user_uuid") or "") != str(row.get("uuid") or username)
        or session.get("revoked")
    ):
        raise PairingRefused("user_unavailable")
    if enrol_code and not household_managed(row):
        raise PairingRefused("vault_passkey_required")
    return await vault_key(username)


async def delete_vault(username: str) -> None:
    if username:
        await db.delete(f"{_VAULT_PREFIX}{username}")
        from .profile_code import ATTEMPTS, key

        await db.delete(key(username))
        await db.delete(ATTEMPTS + key(username))


async def create_session(
    *,
    username: str,
    user_uuid: str,
    app_public_key_jwk: dict[str, Any],
    device_label: str,
    ip: str | None,
    key_protection: str | None = None,
    profile_code_required: bool = True,
) -> dict[str, Any]:
    thumbprint = jwk_thumbprint(app_public_key_jwk)
    session_id = secrets.token_urlsafe(16)
    from .posture import device_mac_for_ip

    device_mac = await device_mac_for_ip(ip)
    now = _now().isoformat()
    session = {
        "session_id": session_id,
        "device_mac": device_mac,
        "username": username,
        "user_uuid": user_uuid,
        "device_label": device_label,
        "app_public_key_jwk": {
            k: app_public_key_jwk[k] for k in ("kty", "crv", "x", "y")
        },
        "key_thumbprint": thumbprint,
        "created_at": now,
        "last_seen_at": now,
        "last_seen_ip": ip,
        "key_protection": normalise_key_protection(key_protection),
        "profile_code_required": profile_code_required is not False,
        "revoked": False,
    }
    async with security_lock(f"browser-thumbprint:{thumbprint}"):
        await _replace_previous_pairing(thumbprint, username)
        await db.set(f"{_SESSION_PREFIX}{session_id}", session)
        await db.sadd(f"{_BY_USER_PREFIX}{username}", session_id)
        await db.set(f"{_BY_THUMBPRINT_PREFIX}{thumbprint}", session_id)
    _logger.info("browser session %s created for %s (%s)", session_id, username, ip)
    return session


async def _replace_previous_pairing(thumbprint: str, username: str) -> None:
    previous = await db.get(f"{_BY_THUMBPRINT_PREFIX}{thumbprint}")
    if isinstance(previous, str) and previous:
        prior = await get_session(previous)
        if prior is not None and prior.get("key_thumbprint") != thumbprint:
            return
        if prior is not None and not prior.get("revoked"):
            if prior.get("username") != username:
                _logger.warning(
                    "browser key %s is paired to %s; refused for %s",
                    thumbprint[:12],
                    prior.get("username"),
                    username,
                )
                raise PairingRefused("key_in_use")
        await revoke_session(
            previous, reason="key re-paired", expected_thumbprint=thumbprint
        )


async def get_session(
    session_id: str, *, with_seen: bool = True
) -> dict[str, Any] | None:
    record, marker = await _read_browser_session(session_id, with_seen=with_seen)
    if record is not None and marker is not None and not record.get("revoked"):
        return {**record, "revoked": True}
    return record


async def _read_browser_session(
    session_id: str, *, with_seen: bool
) -> tuple[dict[str, Any] | None, Any]:
    if not session_id or len(session_id) > 64:
        return None, None
    keys = [f"{_SESSION_PREFIX}{session_id}", f"{_REVOKED_MARK_PREFIX}{session_id}"]
    if with_seen:
        keys.append(f"{_SEEN_PREFIX}{session_id}")
    record, marker, *liveness = await db.mget(keys)
    if not isinstance(record, dict):
        return None, marker
    seen = liveness[0] if with_seen else None
    if isinstance(seen, dict):
        record = {
            **record,
            "last_seen_at": seen.get("at") or record.get("last_seen_at"),
            "last_seen_ip": seen.get("ip") or record.get("last_seen_ip"),
        }
    return record, marker


async def session_by_thumbprint(thumbprint: str) -> dict[str, Any] | None:
    if not thumbprint or len(thumbprint) > 64:
        return None
    session_id = await db.get(f"{_BY_THUMBPRINT_PREFIX}{thumbprint}")
    if not isinstance(session_id, str):
        return None
    session, marker = await _read_browser_session(session_id, with_seen=True)
    if marker is not None:
        if not await _recover_interrupted_rotation(session_id, thumbprint, marker):
            return None
        session = await get_session(session_id)
    if (
        session is None
        or session.get("key_thumbprint") != thumbprint
        or not await session_identity_is_active(session)
    ):
        return None
    return session


async def list_sessions(username: str) -> list[dict[str, Any]]:
    ids = await db.smembers(f"{_BY_USER_PREFIX}{username}")
    out: list[dict[str, Any]] = []
    for session_id in sorted(ids or []):
        record = await get_session(str(session_id))
        if record is None:
            await db.srem(f"{_BY_USER_PREFIX}{username}", session_id)
            continue
        if record.get("revoked"):
            continue
        out.append(_public_view(record))
    out.sort(key=lambda s: s.get("created_at") or "", reverse=True)
    return out


async def has_paired_device(username: str, mac: str) -> bool:
    for session_id in await db.smembers(f"{_BY_USER_PREFIX}{username}") or ():
        session = await get_session(str(session_id))
        if (
            session
            and str(session.get("device_mac") or "").casefold() == mac.casefold()
            and await session_identity_is_active(session)
        ):
            return True
    return False


async def indexed_browser_session_batches(
    username: str, user_uuid: str
) -> AsyncIterator[list[tuple[dict[str, Any], Any]]]:
    identifiers = list(
        await db.smembers_confirmed(f"{_BY_USER_PREFIX}{username}", primary_only=True)
    )
    for offset in range(0, len(identifiers), 64):
        batch = identifiers[offset : offset + 64]
        rows = await _browser_session_rows(batch, require_complete=True)
        sessions = []
        for session_id, record, marker, seen in zip(
            batch, rows[::3], rows[1::3], rows[2::3], strict=True
        ):
            if record is None:
                continue
            if not isinstance(record, dict) or record.get("session_id") != session_id:
                raise ValueError("Invalid indexed browser session")
            if (
                marker is not None
                or record.get("revoked")
                or record.get("username") != username
                or record.get("user_uuid") != user_uuid
            ):
                continue
            sessions.append((record, seen))
        if sessions:
            yield sessions


async def indexed_browser_contacts(
    username: str, user_uuid: str
) -> list[datetime | None]:
    contacts = []
    now = _now()
    async for sessions in indexed_browser_session_batches(username, user_uuid):
        for record, seen in sessions:
            latest = seen.get("at") if isinstance(seen, dict) else None
            stamp = latest or record.get("last_seen_at")
            try:
                contact = (
                    datetime.fromisoformat(stamp) if isinstance(stamp, str) else None
                )
            except ValueError:
                contact = None
            if contact is not None and contact.tzinfo is None:
                contact = contact.replace(tzinfo=UTC)
            contacts.append(contact if contact is not None and contact <= now else None)
    return contacts


def _public_view(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "session_id": record.get("session_id"),
        "username": record.get("username"),
        "device_label": record.get("device_label"),
        "key_thumbprint": record.get("key_thumbprint"),
        "key_protection": record.get("key_protection"),
        "created_at": record.get("created_at"),
        "last_seen_at": record.get("last_seen_at"),
        "last_seen_ip": record.get("last_seen_ip"),
    }


async def _mark_browser_session_revoked(
    session_id: str, record: dict[str, Any], reason: str, *, strict: bool
) -> bool:
    write = db.set_durable if strict else db.set
    retention = revoked_session_retention_seconds()
    if strict:
        if await _write_revocation_marker(session_id, durable=True) is not True:
            raise RuntimeError("Browser revocation marker could not be persisted")
    elif await db.get(f"{_REVOKED_MARK_PREFIX}{session_id}") is None:
        await _write_revocation_marker(session_id, durable=False, expire=retention)
    already = bool(record.get("revoked"))
    if not already:
        record = {
            **record,
            "revoked": True,
            "revoked_at": _now().isoformat(),
            "revoked_reason": reason[:120],
        }
    if strict or not already:
        record_written = await write(
            f"{_SESSION_PREFIX}{session_id}",
            record,
            expire=retention,
        )
        if strict and record_written is not True:
            raise RuntimeError("Browser session revocation could not be persisted")
    if strict:
        await _write_revocation_marker(session_id, durable=True, expire=retention)
    return already


async def _write_revocation_marker(
    session_id: str, *, durable: bool, expire: int | None = None
) -> bool:
    write = db.set_durable if durable else db.set
    return await write(
        f"{_REVOKED_MARK_PREFIX}{session_id}",
        {"revoked": True},
        expire=expire,
    )


async def _withdraw_indexed_access(
    database, index: str, prefixes: tuple[str, ...], *, strict: bool
) -> None:
    if not strict:
        for digest in await database.smembers(index) or ():
            for prefix in prefixes:
                await database.delete(prefix + digest)
        await database.delete(index)
        return

    for digest in await database.smembers_confirmed(index):
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise RuntimeError("Browser access index contains an invalid digest")
        confirmed = True
        for prefix in prefixes:
            if (
                await database.delete_confirmed(prefix + digest, file_first=True)
                is not True
            ):
                confirmed = False
        if confirmed:
            await database.srem(index, digest)
    if await database.smembers_confirmed(index):
        raise RuntimeError("Indexed browser access withdrawal incomplete")


async def _withdraw_browser_session_access(
    session_id: str, reason: str, *, strict: bool
) -> None:
    from .certs import revoke_session_certs
    from .remote_routes import revoke_remote_for_session

    if strict:
        cleanups = (
            partial(revoke_remote_for_session, session_id, strict=True),
            partial(_withdraw_tunnel_tokens, session_id, strict=True),
            partial(revoke_session_certs, session_id, reason=reason, strict=True),
        )
        error = None
        for cleanup in cleanups:
            try:
                await cleanup()
            except Exception as exc:
                error = error or exc
        if error is not None:
            raise RuntimeError("Browser session withdrawal incomplete") from error
    else:
        await _withdraw_tunnel_tokens(session_id, strict=False)
        await revoke_session_certs(session_id, reason=reason)
        await revoke_remote_for_session(session_id)


async def _withdraw_tunnel_tokens(session_id: str, *, strict: bool) -> None:
    async with security_lock(f"browser-tunnel-token:{session_id}"):
        await _withdraw_indexed_access(
            db,
            f"{_SESSION_TOKENS_PREFIX}{session_id}",
            (_TOKEN_PREFIX, _TOKEN_IP_PREFIX),
            strict=strict,
        )


async def revoke_session(
    session_id: str,
    *,
    username: str | None = None,
    reason: str = "",
    strict: bool = False,
    expected_thumbprint: str | None = None,
) -> bool:
    async with security_lock(f"browser-session:{session_id}"):
        if strict:
            (record,) = await db.mget_confirmed_records(
                [f"{_SESSION_PREFIX}{session_id}"]
            )
            if (
                not isinstance(record, dict)
                or record.get("session_id") != session_id
                or (username is not None and record.get("username") != username)
            ):
                raise RuntimeError("Browser session ownership could not be confirmed")
        else:
            record = await db.get(f"{_SESSION_PREFIX}{session_id}")
        if not isinstance(record, dict):
            return False
        if username is not None and record.get("username") != username:
            return False
        if (
            expected_thumbprint is not None
            and record.get("key_thumbprint") != expected_thumbprint
        ):
            return False
        already = await _mark_browser_session_revoked(
            session_id, record, reason, strict=strict
        )
    await _withdraw_browser_session_access(session_id, reason, strict=strict)
    await db.delete(f"{_NONCE_PREFIX}{session_id}")
    await db.delete(f"{_SEEN_PREFIX}{session_id}")
    from .posture import DEVICE_PREFIX
    from .posture import PREFIX as POSTURE_PREFIX

    await db.delete(DEVICE_PREFIX + session_id)
    await db.delete(POSTURE_PREFIX + session_id)
    try:
        from .notifications import purge_session

        await purge_session(db, session_id)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(
            "inbox purge for browser session %s failed: %s", session_id, exc
        )
    if thumbprint := record.get("key_thumbprint"):
        await _retire_thumbprint_index(thumbprint, session_id)
    if already:
        return False
    _logger.info(
        "browser session %s of %s revoked (%s)",
        session_id,
        record.get("username"),
        reason or "no reason given",
    )
    return True


async def rekey_session(
    *,
    session_id: str,
    old_thumbprint: str,
    new_public_key_jwk: dict[str, Any],
    key_protection: str | None = None,
) -> dict[str, Any]:
    if not _valid_app_jwk(new_public_key_jwk):
        raise PairingRefused("invalid_key")
    new_thumbprint = jwk_thumbprint(new_public_key_jwk)
    if hmac.compare_digest(new_thumbprint, old_thumbprint or ""):
        raise PairingRefused("key_in_use")
    try:
        async with (
            security_lock(f"browser-thumbprint:{new_thumbprint}"),
            security_lock(f"browser-session:{session_id}"),
        ):
            record = await _persist_key_rotation(
                session_id,
                old_thumbprint,
                new_public_key_jwk,
                new_thumbprint,
                key_protection,
            )
    except OSError as error:
        raise PairingRefused("rekey_unavailable") from error

    from .certs import revoke_session_certs

    await revoke_session_certs(session_id, reason="app key rotated")
    if await db.get(f"{_REVOKED_MARK_PREFIX}{session_id}"):
        await revoke_session(session_id, reason="revoked during key rotation")
        raise PairingRefused("session_revoked")
    _logger.info(
        "browser session %s of %s moved to a new key (%s)",
        session_id,
        record.get("username"),
        record["key_protection"] or "unspecified",
    )
    return record


async def _persist_key_rotation(
    session_id: str,
    old_thumbprint: str,
    new_public_key_jwk: dict[str, Any],
    new_thumbprint: str,
    key_protection: str | None,
) -> dict[str, Any]:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS
    from .remote_routes import close_remote_streams

    try:
        previous = await _require_token_session(session_id, old_thumbprint)
    except PairingRefused as error:
        if str(error) == "token_unavailable":
            raise PairingRefused("rekey_unavailable") from error
        raise
    updated = {
        **previous,
        "app_public_key_jwk": {
            field: new_public_key_jwk[field] for field in ("kty", "crv", "x", "y")
        },
        "key_thumbprint": new_thumbprint,
        "key_protection": normalise_key_protection(key_protection),
        "rekeyed_at": _now().isoformat(),
    }
    key = f"{_SESSION_PREFIX}{session_id}"
    marker_key = f"{_REVOKED_MARK_PREFIX}{session_id}"
    marker = {
        "revoked": True,
        "key_rotation": {"previous": previous, "updated": updated},
    }
    durable = not (IS_DEVELOPMENT or IS_WINDOWS)
    await _claim_rotation_index(new_thumbprint, session_id, durable=durable)
    try:
        write_marker = db.set_durable if durable else db.set
        if await write_marker(marker_key, marker) is not True:
            raise PairingRefused("rekey_unavailable")
        saved = (
            await db.replace_matching_durable(key, previous, updated)
            if durable
            else await db.set(key, updated)
        )
        if saved is not True:
            raise PairingRefused("rekey_unavailable")
    except (Exception, asyncio.CancelledError):
        if await _restore_rotation_record(key, previous, updated, durable=durable):
            await _retire_thumbprint_index(new_thumbprint, session_id)
            await _clear_rotation_marker(marker_key, marker, durable=durable)
        else:
            close_remote_streams(session_id)
            _logger.error(
                "Browser key rotation rollback unconfirmed for %s", session_id
            )
        raise
    close_remote_streams(session_id, key_thumbprint=old_thumbprint)
    if not await _clear_rotation_marker(marker_key, marker, durable=durable):
        raise PairingRefused("rekey_unavailable")
    await _retire_thumbprint_index(old_thumbprint, session_id)
    return updated


async def _claim_rotation_index(
    thumbprint: str, session_id: str, *, durable: bool
) -> None:
    key = f"{_BY_THUMBPRINT_PREFIX}{thumbprint}"
    holder = await db.get(key)
    if holder is not None and not isinstance(holder, str):
        raise PairingRefused("rekey_unavailable")
    if holder is not None and holder != session_id:
        existing = await get_session(holder, with_seen=False)
        if (
            existing is not None
            and existing.get("key_thumbprint") == thumbprint
            and not existing.get("revoked")
        ):
            raise PairingRefused("key_in_use")
    if durable and await db.confirm_durable_candidates(key, [None, holder]) is not True:
        raise PairingRefused("rekey_unavailable")
    write = db.set_durable if durable else db.set
    if await write(key, session_id) is not True:
        await _retire_thumbprint_index(thumbprint, session_id)
        raise PairingRefused("rekey_unavailable")


async def _restore_rotation_record(
    key: str, previous: dict[str, Any], updated: dict[str, Any], *, durable: bool
) -> bool:
    if durable:
        if await db.confirm_durable_value(key, previous) is True:
            return True
        return (
            await db.confirm_durable_candidates(key, [previous, updated]) is True
            and await db.set_durable(key, previous) is True
        )
    current = await db.get(key)
    return current == previous or (
        current == updated and await db.set(key, previous) is True
    )


async def _clear_rotation_marker(key: str, marker: dict, *, durable: bool) -> bool:
    if durable:
        return await db.delete_matching_durable(key, marker)
    if await db.get(key) == marker:
        await db.delete(key)
    return await db.get(key) is None


async def _recover_interrupted_rotation(
    session_id: str, thumbprint: str, marker: Any
) -> bool:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    rotation = marker.get("key_rotation") if isinstance(marker, dict) else None
    if not isinstance(rotation, dict):
        return False
    previous, updated = rotation.get("previous"), rotation.get("updated")
    if not isinstance(previous, dict) or not isinstance(updated, dict):
        return False
    old = previous.get("key_thumbprint")
    new = updated.get("key_thumbprint")
    if (
        not isinstance(old, str)
        or not isinstance(new, str)
        or thumbprint not in (old, new)
        or previous.get("session_id") != session_id
        or updated.get("session_id") != session_id
    ):
        return False
    marker_key = f"{_REVOKED_MARK_PREFIX}{session_id}"
    session_key = f"{_SESSION_PREFIX}{session_id}"
    index = f"{_BY_THUMBPRINT_PREFIX}{old}"
    durable = not (IS_DEVELOPMENT or IS_WINDOWS)
    try:
        async with (
            security_lock(f"browser-thumbprint:{old}", timeout=0),
            security_lock(f"browser-session:{session_id}", timeout=0),
        ):
            current = await db.get(marker_key)
            if current is None:
                return True
            if current != marker or await db.get(index) != session_id:
                return False
            if durable and (
                await db.confirm_durable_candidates(marker_key, [None, marker])
                is not True
                or await db.confirm_durable_value(index, session_id) is not True
            ):
                return False
            if not await _restore_rotation_record(
                session_key, previous, updated, durable=durable
            ):
                return False
            await _retire_thumbprint_index(new, session_id)
            return await _clear_rotation_marker(marker_key, marker, durable=durable)
    except OSError:
        return False


async def _retire_thumbprint_index(thumbprint: str, session_id: str) -> None:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    key = f"{_BY_THUMBPRINT_PREFIX}{thumbprint}"
    if IS_DEVELOPMENT or IS_WINDOWS:
        if await db.get(key) == session_id:
            await db.delete(key)
    else:
        await db.delete_matching_durable(key, session_id)


async def _confirmed_browser_session_ids(username: str) -> set[str]:
    session_ids: set[str] = set()
    seen: set[str] = set()
    async for keys in db.iter_confirmed_key_batches(f"{_SESSION_PREFIX}*", 100):
        for start in range(0, len(keys), 100):
            batch = list(
                dict.fromkeys(
                    key for key in keys[start : start + 100] if key not in seen
                )
            )
            if not batch:
                continue
            seen.update(batch)
            records = await db.mget_confirmed_records(batch)
            for key, record in zip(batch, records, strict=True):
                if record is None:
                    continue
                if (
                    not isinstance(record, dict)
                    or not isinstance(record.get("username"), str)
                    or not isinstance(record.get("session_id"), str)
                    or key != f"{_SESSION_PREFIX}{record['session_id']}"
                ):
                    raise RuntimeError(
                        "Browser session inventory contains an invalid record"
                    )
                if record["username"] == username:
                    session_ids.add(record["session_id"])
    return session_ids


async def revoke_all_for_user(
    username: str, *, reason: str = "", strict: bool = False
) -> int:
    if not username:
        return 0
    failed = False
    try:
        await void_enrol_code(username, strict=strict)
    except Exception as exc:  # noqa: BLE001
        failed = True
        _logger.warning("pairing code void for %s failed: %s", username, exc)
    try:
        ids = (
            await _confirmed_browser_session_ids(username)
            if strict
            else await db.smembers(f"{_BY_USER_PREFIX}{username}")
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("browser session sweep for %s failed: %s", username, exc)
        if strict:
            raise RuntimeError("Browser session enumeration failed") from exc
        return 0
    count = 0
    for session_id in list(ids or []):
        try:
            if await revoke_session(
                str(session_id), username=username, reason=reason, strict=strict
            ):
                count += 1
        except Exception as exc:  # noqa: BLE001
            failed = True
            _logger.warning("revoke of browser session %s failed: %s", session_id, exc)
    if strict and failed:
        raise RuntimeError("Browser access withdrawal incomplete")
    return count


def browser_address_max_age_seconds() -> int:
    try:
        recheck = int(str(_get_system_value("BROWSER_EVENTS_RECHECK_SECONDS", "60")))
    except (TypeError, ValueError):
        recheck = 60
    return max(30, 3 * recheck)


async def live_browser_addresses(
    now: datetime | None = None, *, require_complete: bool = False
) -> list[tuple[str, str]]:
    cutoff = (now or _now()) - timedelta(seconds=browser_address_max_age_seconds())
    try:
        pattern = f"{_SESSION_PREFIX}*"
        keys = (
            await db.read_confirmed_keys(pattern, _DNS_ADDRESS_SCAN_COUNT)
            if require_complete
            else await db.keys(pattern)
        )
    except Exception as exc:  # noqa: BLE001
        if require_complete:
            raise
        _logger.debug("browser address scan failed: %s", exc)
        return []
    pairs: dict[tuple[str, str], None] = {}
    batch_size = 64
    for offset in range(0, len(keys), batch_size):
        session_ids = [
            key.removeprefix(_SESSION_PREFIX)
            for key in keys[offset : offset + batch_size]
        ]
        candidates = await _recent_browser_addresses(
            session_ids, cutoff, require_complete=require_complete
        )
        active = await _active_browser_address_owners(
            [(username, user_uuid) for username, user_uuid, _ip in candidates],
            require_complete=require_complete,
        )
        for username, user_uuid, ip in candidates:
            if (username, user_uuid) in active:
                pairs[(username, ip)] = None
    return list(pairs)


async def _browser_session_rows(
    session_ids: list[str], *, require_complete: bool
) -> list[Any]:
    batch = [
        prefix + session_id
        for session_id in session_ids
        for prefix in (_SESSION_PREFIX, _REVOKED_MARK_PREFIX, _SEEN_PREFIX)
    ]
    read = db.mget_confirmed_records if require_complete else db.mget
    return await read(batch)


async def _recent_browser_addresses(
    session_ids: list[str], cutoff: datetime, *, require_complete: bool
) -> list[tuple[str, str, str]]:
    rows = await _browser_session_rows(session_ids, require_complete=require_complete)
    candidates = []
    for session_id, record, marker, seen in zip(
        session_ids, rows[::3], rows[1::3], rows[2::3], strict=True
    ):
        if (
            marker is not None
            or not isinstance(record, dict)
            or record.get("revoked")
            or record.get("session_id") != session_id
            or not isinstance(seen, dict)
        ):
            continue
        username = record.get("username")
        user_uuid = record.get("user_uuid")
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(user_uuid, str)
            or not user_uuid
        ):
            continue
        try:
            at = datetime.fromisoformat(str(seen.get("at")))
        except ValueError:
            continue
        if at.tzinfo is None:
            at = at.replace(tzinfo=UTC)
        address = seen.get("ip")
        if (
            at >= cutoff
            and isinstance(address, str)
            and (ip := normalise_client_ip(address)) is not None
        ):
            candidates.append((username, user_uuid, ip))
    return candidates


async def _active_browser_address_owners(
    candidates: list[tuple[str, str]], *, require_complete: bool
) -> set[tuple[str, str]]:
    owners = dict.fromkeys(candidates)
    if not owners:
        return set()
    batch = [
        key
        for username, user_uuid in owners
        for key in (
            DatabaseKeys.username_index_key(username),
            DatabaseKeys.user_key_by_uuid(user_uuid),
        )
    ]
    read = db.mget_confirmed_records if require_complete else db.mget
    rows = await read(batch)
    return {
        owner
        for owner, current_uuid, user in zip(owners, rows[::2], rows[1::2], strict=True)
        if current_uuid == owner[1]
        and isinstance(user, dict)
        and user
        and user.get("is_active", True)
        and str(user.get("uuid") or owner[0]) == owner[1]
    }


async def touch_session(session_id: str, ip: str | None) -> None:
    if not session_id or len(session_id) > 64:
        return
    await db.set(
        f"{_SEEN_PREFIX}{session_id}",
        {"at": _now().isoformat(), "ip": ip},
        expire=revoked_session_retention_seconds(),
    )


_TOUCH_INTERVAL_SECONDS = 60.0
_touched_until: dict[str, tuple[float, str | None]] = {}


async def touch_session_throttled(session_id: str, ip: str | None) -> None:
    now = time.monotonic()
    until, last_ip = _touched_until.get(session_id, (0.0, None))
    if until > now and last_ip == ip:
        return
    if len(_touched_until) > 4096:
        _touched_until.clear()
    _touched_until[session_id] = (now + _TOUCH_INTERVAL_SECONDS, ip)
    try:
        await touch_session(session_id, ip)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("browser session touch failed: %s", exc)


async def issue_token(
    session_id: str, *, expected_thumbprint: str | None = None
) -> tuple[str, int]:
    try:
        async with security_lock(f"browser-tunnel-token:{session_id}"):
            record = await _require_token_session(session_id, expected_thumbprint)
            return await _publish_tunnel_token(session_id, record)
    except (OSError, TimeoutError) as error:
        raise PairingRefused("token_unavailable") from error


async def _require_token_session(
    session_id: str, expected_thumbprint: str | None
) -> dict[str, Any]:
    try:
        record, marker = await db.mget_confirmed_records(
            [f"{_SESSION_PREFIX}{session_id}", f"{_REVOKED_MARK_PREFIX}{session_id}"]
        )
        if (
            marker is None
            and isinstance(record, dict)
            and record.get("session_id") == session_id
            and (
                expected_thumbprint is None
                or record.get("key_thumbprint") == expected_thumbprint
            )
            and await session_identity_is_active(record)
        ):
            return record
    except Exception as error:
        raise PairingRefused("token_unavailable") from error
    raise PairingRefused("session_revoked")


async def _publish_tunnel_token(
    session_id: str, record: dict[str, Any]
) -> tuple[str, int]:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    ttl = token_ttl_seconds()
    token = secrets.token_urlsafe(32)
    digest = _sha256_hex(token)
    index = f"{_SESSION_TOKENS_PREFIX}{session_id}"
    key = f"{_TOKEN_PREFIX}{digest}"
    thumbprint = record["key_thumbprint"]
    await db.sadd(index, digest)
    if await db.sismember(index, digest) is not True:
        raise PairingRefused("token_unavailable")
    try:
        if (
            await db.set(
                key,
                {
                    "session_id": session_id,
                    "username": record["username"],
                    "key_thumbprint": thumbprint,
                    "expires_at": (_now() + timedelta(seconds=ttl)).isoformat(),
                },
                expire=ttl,
            )
            is not True
        ):
            raise PairingRefused("token_unavailable")
        if not await db.expire(index, ttl) and not (IS_DEVELOPMENT or IS_WINDOWS):
            raise PairingRefused("token_unavailable")
        await _retire_old_tokens(
            index, keep=live_tokens_per_session() - 1, exclude=digest
        )
        await _require_token_session(session_id, thumbprint)
    except (Exception, asyncio.CancelledError):
        if await db.delete_confirmed(key, file_first=True) is True:
            await db.srem(index, digest)
        raise
    return token, ttl


async def _retire_old_tokens(index: str, *, keep: int, exclude: str) -> None:
    live: list[tuple[str, str]] = []
    for digest in set(await db.smembers(index) or ()) - {exclude}:
        record = await db.get(f"{_TOKEN_PREFIX}{digest}")
        if not isinstance(record, dict):
            await db.srem(index, digest)
            await db.delete(f"{_TOKEN_IP_PREFIX}{digest}")
            continue
        live.append((str(record.get("expires_at") or ""), str(digest)))
    live.sort(reverse=True)
    for _expires, digest in live[max(keep, 0) :]:
        await db.delete(f"{_TOKEN_PREFIX}{digest}")
        await db.delete(f"{_TOKEN_IP_PREFIX}{digest}")
        await db.srem(index, digest)


async def _bind_token_address(digest: str, record: dict[str, Any], ip: str) -> None:
    ttl = token_ttl_seconds()
    try:
        expires = datetime.fromisoformat(str(record.get("expires_at")))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        ttl = max(1, int((expires - _now()).total_seconds()) + 1)
    except ValueError:
        pass
    key = f"{_TOKEN_IP_PREFIX}{digest}"
    if await db.set_nx(key, ip, expire=ttl):
        return
    bound = await db.get(key)
    if isinstance(bound, str) and hmac.compare_digest(bound, ip):
        return
    raise TokenAddressMismatch(
        "token bound to another address" if bound else "token binding unavailable"
    )


async def session_identity_is_active(session: dict[str, Any]) -> bool:
    username = str(session.get("username") or "")
    if not username or session.get("revoked"):
        return False
    row = await db.get_user_by_username(username)
    return bool(
        row
        and row.get("is_active", True)
        and str(session.get("user_uuid") or "") == str(row.get("uuid") or username)
    )


async def verify_tunnel_token(token: str | None, ip: str | None = None) -> dict | None:
    if not token or len(token) > 256:
        return None
    digest = _sha256_hex(token)
    record = await db.get(f"{_TOKEN_PREFIX}{digest}")
    if not isinstance(record, dict):
        return None
    session_id = str(record.get("session_id") or "")
    session = await _session_for_tunnel_record(record)
    if session is None:
        return None
    client_ip = normalise_client_ip(ip)
    if token_bind_ip_enabled():
        if client_ip is None:
            return None
        try:
            await _bind_token_address(digest, record, client_ip)
        except TokenAddressMismatch:
            _logger.warning(
                "browser token of session %s refused: used from %s, bound elsewhere",
                session_id,
                client_ip,
            )
            raise
    await touch_session_throttled(session_id, client_ip or ip)
    return {
        "username": str(record.get("username") or session.get("username")),
        "session_id": session_id,
        "user_uuid": session.get("user_uuid"),
    }


async def tunnel_token_live(token: str | None) -> bool:
    if not token or len(token) > 256:
        return False
    record = await db.get(f"{_TOKEN_PREFIX}{_sha256_hex(token)}")
    if not isinstance(record, dict):
        return False
    return await _session_for_tunnel_record(record) is not None


async def _session_for_tunnel_record(record: dict[str, Any]) -> dict[str, Any] | None:
    session = await get_session(str(record.get("session_id") or ""), with_seen=False)
    if (
        session is None
        or (
            "key_thumbprint" in record
            and record["key_thumbprint"] != session.get("key_thumbprint")
        )
        or record.get("username") != session.get("username")
        or not await session_identity_is_active(session)
    ):
        return None
    return session


def dpop_nonce_grace_seconds() -> int:
    return _int_setting("BROWSER_DPOP_NONCE_GRACE_SECONDS", 30, 5, 120)


def _recent_nonce_key(session_id: str, nonce: str) -> str:
    return f"{_NONCE_RECENT_PREFIX}{session_id}:{_sha256_hex(nonce)}"


async def _remember_nonce(session_id: str, nonce: str) -> None:
    grace = dpop_nonce_grace_seconds()
    await db.set(_recent_nonce_key(session_id, nonce), time.time(), expire=grace)


async def new_nonce(session_id: str) -> str:
    nonce = secrets.token_urlsafe(24)
    key = f"{_NONCE_PREFIX}{session_id}"
    previous = await db.get(key)
    if isinstance(previous, str):
        await _remember_nonce(session_id, previous)
    await _remember_nonce(session_id, nonce)
    await db.set(key, nonce, expire=token_ttl_seconds() + _NONCE_GRACE_SECONDS)
    return nonce


async def nonce_matches(session_id: str, presented: str | None) -> bool:
    if not presented or len(presented) > 128:
        return False
    current = await db.get(f"{_NONCE_PREFIX}{session_id}")
    if isinstance(current, str) and hmac.compare_digest(current, presented):
        return True
    issued = await db.get(_recent_nonce_key(session_id, presented))
    if not isinstance(issued, int | float):
        return False
    return 0 <= time.time() - float(issued) <= dpop_nonce_grace_seconds()


async def consume_jti(jti: str, ttl: int) -> bool:
    if not jti or len(jti) > 128:
        return False
    return bool(await db.set_nx(f"{_JTI_PREFIX}{jti}", "1", expire=ttl))


__all__ = [
    "DPoPNonceRequired",
    "PairingRefused",
    "TokenAddressMismatch",
    "consume_jti",
    "create_session",
    "dpop_nonce_grace_seconds",
    "dpop_skew_seconds",
    "get_session",
    "issue_pair_code",
    "issue_token",
    "jwk_thumbprint",
    "list_sessions",
    "new_nonce",
    "nonce_matches",
    "pair_code_ttl_seconds",
    "pkce_challenge",
    "policy_poll_seconds",
    "redeem_pair_code",
    "redirect_schemes",
    "revoke_all_for_user",
    "unlock_vault",
    "guardian_code_opens_vault",
    "household_managed",
    "vault_key",
    "delete_vault",
    "valid_code_verifier",
    "revoke_session",
    "rekey_session",
    "create_pair_approval",
    "consume_pair_approval",
    "discard_pair_approval",
    "pair_approval_ttl_seconds",
    "redirect_purpose",
    "normalise_key_protection",
    "tunnel_token_live",
    "session_by_thumbprint",
    "token_bind_ip_enabled",
    "normalise_client_ip",
    "token_ttl_seconds",
    "validate_redirect_uri",
    "verify_tunnel_token",
]
