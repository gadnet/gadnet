#!/usr/bin/env python3

import asyncio
import json
from collections.abc import Callable
from contextlib import nullcontext
from typing import Any

from redis.exceptions import WatchError

from ...core.database import db
from ...core.exceptions import WebAuthnError
from ...infrastructure.logging.logger_factory import get_module_logger
from ..security_lock import webauthn_storage_lock

_logger = get_module_logger(__name__)


class AtomicKeyMissing(WebAuthnError):
    pass


def _to_wire(key: str, value: Any) -> str | bytes:
    if isinstance(value, (str, bytes)):
        return value
    from ...core.config import get_config
    from ...core.db_utils.bytes_json import bytes_default

    serialized = json.dumps(value, default=bytes_default)
    if get_config().security.ENCRYPT_REDIS_DATA and db._is_sensitive_key(key):
        from ...infrastructure.security.crypto_utils import CryptoUtils

        return CryptoUtils.encrypt_data(serialized)
    return serialized


async def _update_watched_value(key: str, update_func: Callable[[Any], Any]) -> Any:
    backend = db.redis_backend
    if backend.client is None:
        raise WebAuthnError("Redis unavailable for atomic WebAuthn update")

    async with backend.client.pipeline() as pipe:
        await pipe.watch(key)
        raw = await pipe.get(key)
        if raw is None:
            raise AtomicKeyMissing("Key not found during atomic WebAuthn update")
        current = await backend._decode_batch_value(key, raw)
        if current is None:
            raise WebAuthnError("Watched value could not be decoded")
        updated = update_func(current)
        pipe.multi()
        pipe.set(key, _to_wire(key, updated), xx=True, keepttl=True)
        result = await pipe.execute()
        if not isinstance(result, list) or len(result) != 1 or result[0] is not True:
            raise WebAuthnError("Redis did not confirm the atomic WebAuthn update")
        return updated


async def atomic_update_with_retry(
    key: str,
    update_func: Callable[[Any], Any],
    max_retries: int = 3,
    retry_delay_base: float = 0.01,
) -> Any:
    file_backend = db.file_backend
    for attempt in range(1, max_retries + 1):
        try:
            async with (
                webauthn_storage_lock(key)
                if file_backend is not None
                else nullcontext()
            ):
                updated = await _update_watched_value(key, update_func)
                if file_backend is not None:
                    await _mirror_update(file_backend, key, updated)
                return updated
        except WatchError as error:
            if attempt == max_retries:
                raise WebAuthnError(
                    "Atomic update failed due to concurrent writes"
                ) from error
            await asyncio.sleep(retry_delay_base * attempt)
            continue
        except WebAuthnError:
            raise
        except Exception as error:
            _logger.warning("Atomic WebAuthn update failed (%s)", type(error).__name__)
            raise WebAuthnError("Atomic WebAuthn update failed") from error

    raise WebAuthnError("No atomic WebAuthn update attempted")


async def _mirror_update(file_backend, key: str, updated: Any) -> None:
    try:
        if not await file_backend.set(key, updated):
            raise RuntimeError("File backend did not acknowledge the update")
    except Exception as error:
        _logger.warning(
            "WebAuthn Redis update could not be mirrored (%s)", type(error).__name__
        )
