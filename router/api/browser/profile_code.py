import hashlib
import hmac
import re
import secrets

from api.infrastructure.security.crypto_utils import (
    hash_password_async,
    verify_password_async,
)

PREFIX = "browser:profile_code:"
ATTEMPTS = "browser:profile_code_attempts:"
CODE_RE = re.compile(r"^[0-9]{8,12}$")


_DEFAULT_ATTEMPT_LIMIT = (5, 900)


def key(username: str) -> str:
    return PREFIX + hashlib.sha256(username.encode()).hexdigest()


def _attempt_limit() -> tuple[int, int]:
    from api.core.config import _get_system_value

    raw = str(_get_system_value("BROWSER_RATE_PROFILE_CODE", "5/900"))
    try:
        count, window = (int(part) for part in raw.split("/", 1))
    except (TypeError, ValueError):
        return _DEFAULT_ATTEMPT_LIMIT
    if count < 1 or window < 1:
        return _DEFAULT_ATTEMPT_LIMIT
    return count, window


async def clear_code(db, username: str) -> bool:
    existed = isinstance(await db.get(key(username)), dict)
    await db.delete(key(username))
    await db.delete(ATTEMPTS + key(username))
    return existed


_ANY_REVISION = object()


async def set_code(
    db,
    username: str,
    code: str,
    *,
    must_change: bool = False,
    expected_revision=_ANY_REVISION
) -> str:
    if not CODE_RE.fullmatch(code):
        raise ValueError("profile_code_format")
    hashed = await hash_password_async(code)
    lock = key(username) + ":change_lock"
    token = secrets.token_hex(16)
    if not await db.set_nx(lock, token, expire=30):
        raise ValueError("profile_code_changed")
    try:
        row = await db.get(key(username))
        current = row.get("revision") if isinstance(row, dict) else None
        if expected_revision is not _ANY_REVISION and current != expected_revision:
            raise ValueError("profile_code_changed")
        revision = secrets.token_hex(16)
        await db.set(
            key(username),
            {"hash": hashed, "revision": revision, "must_change": must_change},
        )
        await db.delete(ATTEMPTS + key(username))
        return revision
    finally:
        if await db.get(lock) == token:
            await db.delete(lock)


async def needs_setup(db, username: str) -> bool:
    row = await db.get(key(username))
    return not isinstance(row, dict) or bool(row.get("must_change", True))


def check_new_code(new_code, repeat) -> None:
    if not isinstance(new_code, str) or not CODE_RE.fullmatch(new_code):
        raise ValueError("profile_code_format")
    if new_code != repeat:
        raise ValueError("profile_code_mismatch")


async def verify_code(db, username: str, code: str, *, required: bool = False):
    row = await db.get(key(username))
    if not isinstance(row, dict) or not row.get("hash"):
        if required:
            raise ValueError("profile_code_not_set")
        return None
    if not code:
        raise ValueError("profile_code_required")
    max_attempts, window = _attempt_limit()
    attempts = await db.incr(ATTEMPTS + key(username))
    if attempts == 1:
        await db.expire(ATTEMPTS + key(username), window)
    if attempts > max_attempts:
        raise ValueError("profile_code_locked")
    if not CODE_RE.fullmatch(code) or not await verify_password_async(
        code, row["hash"]
    ):
        raise ValueError("profile_code_invalid")
    await db.delete(ATTEMPTS + key(username))
    return row["revision"]


async def verify_revision(db, record: dict) -> None:
    if record.get("mobile_passkey_only") is True and record.get("method") == "passkey":
        return
    row = await db.get(key(str(record.get("username") or "")))
    revision = record.get("profile_code_revision")
    if isinstance(row, dict):
        if row.get("must_change", True):
            raise ValueError("profile_code_change_required")
        if not revision or not hmac.compare_digest(
            str(revision), str(row.get("revision"))
        ):
            raise ValueError("profile_code_required")
    elif record.get("method") == "native_platform" or revision:
        raise ValueError("profile_code_not_set")
