import hashlib
import secrets
from datetime import UTC, datetime
from typing import Any

from ...auth.webauthn.utils import hash_ceremony_binding
from ...core.config import get_config
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger

_CHALLENGE_PREFIX = "cert_installation_challenge:"
_USED_PREFIX = "cert_installation_used:"


class InvalidInstallationChallenge(ValueError):
    pass


class InstallationChallengeUnavailable(RuntimeError):
    pass


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _timeout() -> int:
    timeout = get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
    if timeout <= 0:
        raise InstallationChallengeUnavailable("Invalid possession challenge timeout")
    return timeout


async def issue_challenge(token: str, device_uuid: str, binding: str) -> str:
    challenge = "gadnet-installation-v1:" + secrets.token_urlsafe(32)
    key = _CHALLENGE_PREFIX + _digest(challenge)
    data = {
        "token_hash": _digest(token),
        "device_uuid": device_uuid,
        "binding": hash_ceremony_binding(binding),
        "created_at": datetime.now(UTC).isoformat(),
    }
    try:
        stored = await db.set_nx(key, data, expire=_timeout())
    except Exception as error:
        raise InstallationChallengeUnavailable(
            "Challenge storage unavailable"
        ) from error
    if not stored:
        raise InstallationChallengeUnavailable("Challenge was not stored")
    return challenge


def _check_context(
    data: Any, token: str, device_uuid: str, binding: str | None
) -> None:
    if not isinstance(data, dict) or not binding:
        raise InvalidInstallationChallenge
    expected = {
        "token_hash": _digest(token),
        "device_uuid": device_uuid,
        "binding": hash_ceremony_binding(binding),
    }
    try:
        for field, value in expected.items():
            if not secrets.compare_digest(data.get(field, ""), value):
                raise InvalidInstallationChallenge
        created = datetime.fromisoformat(data["created_at"])
        age = (datetime.now(UTC) - created).total_seconds()
        if not 0 <= age <= _timeout():
            raise InvalidInstallationChallenge
    except (KeyError, TypeError, ValueError) as error:
        raise InvalidInstallationChallenge from error


async def consume_challenge(
    challenge: str, token: str, device_uuid: str, binding: str | None
) -> None:
    digest = _digest(challenge)
    key = _CHALLENGE_PREFIX + digest
    try:
        data = await db.get(key)
    except Exception as error:
        raise InstallationChallengeUnavailable(
            "Challenge lookup unavailable"
        ) from error
    _check_context(data, token, device_uuid, binding)
    try:
        claimed = await db.set_nx(_USED_PREFIX + digest, "1", expire=_timeout())
    except Exception as error:
        raise InstallationChallengeUnavailable("Challenge claim unavailable") from error
    if not claimed:
        raise InvalidInstallationChallenge
    try:
        await db.delete(key)
    except Exception:
        get_module_logger(__name__).warning(
            "Could not clear consumed installation challenge"
        )
